//! Fluent [`AuditQuery`] builder over any [`HotAuditStore`].

use cantus_fermata::{EpochKey, KeyId, VerifyingKey};
use cantus_tonic::{OctaveId, OpusId, SpanId, TraceId, UserId};

use crate::domain::{AuditEvent, AuditPayloadMode, AuditSeverity, SignedAuditEntry};
use crate::error::ScoreError;
use crate::retention::load_verified_bundles;
use crate::sinks::{ColdBundleStore, HotAuditStore};
use crate::trace::{TraceSummary, summarize_trace};

/// Default cap on the number of entries one [`AuditQuery`] examines.
pub const DEFAULT_MAX_SCANNED_ENTRIES: usize = 100_000;

const SCAN_PAGE: usize = 256;

/// Result item yielded by [`AuditQuery`] containing the signed wire entry and optionally its
/// decrypted/decoded [`AuditEvent`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditRecord {
    /// Tamper-evident signed audit ledger entry.
    pub entry: SignedAuditEntry,
    /// Decrypted (or plaintext opt-in) event payload when an `EpochKey` is supplied or entry is plaintext.
    pub event: Option<AuditEvent>,
}

/// Outcome of [`AuditQuery::run`]: the matching records plus what the scan could not cover.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AuditQueryResult {
    /// Matching records after `skip`/`take`.
    pub records: Vec<AuditRecord>,
    /// Number of entries examined.
    pub scanned_entries: usize,
    /// Entries skipped because their payload could not be opened (wrong key, corrupt payload).
    pub skipped_unreadable: usize,
    /// `true` when the scan stopped at the scan limit before reaching the end of the log.
    pub truncated: bool,
    /// `true` when cold bundles were searched as well as hot storage.
    pub cold_searched: bool,
    /// Cold bundles left out of the search because they failed verification or decoding.
    pub rejected_cold_bundles: usize,
}

struct ColdSource<'a> {
    store: &'a dyn ColdBundleStore,
    resolve_vk: Box<dyn Fn(KeyId) -> Option<VerifyingKey> + 'a>,
}

enum Outcome {
    Matched(Box<AuditRecord>),
    NoMatch,
    Unreadable,
}

struct Scan {
    result: AuditQueryResult,
    to_skip: usize,
    take: usize,
    last_seq: Option<u64>,
}

/// Fluent query builder over a [`HotAuditStore`] scoped to `(OpusId, OctaveId)`.
///
/// A query pages through hot storage by sequence number and stops as soon as `take` is
/// satisfied or [`AuditQuery::max_scan`] entries have been examined. Filters on the decoded
/// event (action, actor, trace, span) have no index and must open every entry in range.
pub struct AuditQuery<'a, H: HotAuditStore> {
    store: &'a H,
    opus_id: OpusId,
    octave_id: OctaveId,
    min_severity: Option<AuditSeverity>,
    since_ms: Option<u64>,
    until_ms: Option<u64>,
    since_seq: Option<u64>,
    decryption_key: Option<&'a EpochKey>,
    action_prefix: Option<String>,
    actor_user: Option<UserId>,
    trace_id: Option<TraceId>,
    span_id: Option<SpanId>,
    parent_span_id: Option<SpanId>,
    descending: bool,
    skip: usize,
    take: Option<usize>,
    max_scan: usize,
    cold: Option<ColdSource<'a>>,
}

impl<'a, H: HotAuditStore> AuditQuery<'a, H> {
    /// Creates a fluent query over `store` for `(opus_id, octave_id)`.
    pub const fn new(store: &'a H, opus_id: OpusId, octave_id: OctaveId) -> Self {
        Self {
            store,
            opus_id,
            octave_id,
            min_severity: None,
            since_ms: None,
            until_ms: None,
            since_seq: None,
            decryption_key: None,
            action_prefix: None,
            actor_user: None,
            trace_id: None,
            span_id: None,
            parent_span_id: None,
            descending: false,
            skip: 0,
            take: None,
            max_scan: DEFAULT_MAX_SCANNED_ENTRIES,
            cold: None,
        }
    }

    /// Sets the hard cap on examined entries (default [`DEFAULT_MAX_SCANNED_ENTRIES`]). When the
    /// cap is reached the scan stops and [`AuditQueryResult::truncated`] is set.
    #[must_use]
    pub const fn max_scan(mut self, limit: usize) -> Self {
        self.max_scan = limit;
        self
    }

    /// Also searches the cold bundles in `cold`, so results (and trace summaries) cover entries
    /// that retention already moved out of hot storage. Only bundles that verify against
    /// `resolve_vk` are searched; the rest are counted in
    /// [`AuditQueryResult::rejected_cold_bundles`].
    #[must_use]
    pub fn with_cold_bundles(
        mut self,
        cold: &'a dyn ColdBundleStore,
        resolve_vk: impl Fn(KeyId) -> Option<VerifyingKey> + 'a,
    ) -> Self {
        self.cold = Some(ColdSource {
            store: cold,
            resolve_vk: Box::new(resolve_vk),
        });
        self
    }

    /// Filters entries with `severity >= level`.
    #[must_use]
    pub const fn min_severity(mut self, level: AuditSeverity) -> Self {
        self.min_severity = Some(level);
        self
    }

    /// Filters entries with `timestamp_ms >= ts_ms`.
    #[must_use]
    pub const fn since_ms(mut self, ts_ms: u64) -> Self {
        self.since_ms = Some(ts_ms);
        self
    }

    /// Filters entries with `timestamp_ms <= ts_ms`.
    #[must_use]
    pub const fn until_ms(mut self, ts_ms: u64) -> Self {
        self.until_ms = Some(ts_ms);
        self
    }

    /// Filters entries with `seq >= min_seq`.
    #[must_use]
    pub const fn since_seq(mut self, min_seq: u64) -> Self {
        self.since_seq = Some(min_seq);
        self
    }

    /// Supplies the audit [`EpochKey`] to decrypt `EncryptedFermata` payloads during querying.
    #[must_use]
    pub const fn with_decryption_key(mut self, key: &'a EpochKey) -> Self {
        self.decryption_key = Some(key);
        self
    }

    /// Filters entries whose decoded `action` starts with `prefix` (e.g., `"clef.auth."`).
    #[must_use]
    pub fn where_action_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.action_prefix = Some(prefix.into());
        self
    }

    /// Filters entries whose decoded `actor_user == Some(user_id)`.
    #[must_use]
    pub const fn where_actor_user(mut self, user_id: UserId) -> Self {
        self.actor_user = Some(user_id);
        self
    }

    /// Filters entries belonging to a single correlated [`TraceId`].
    #[must_use]
    pub const fn where_trace(mut self, trace_id: TraceId) -> Self {
        self.trace_id = Some(trace_id);
        self
    }

    /// Filters entries belonging to a specific [`SpanId`].
    #[must_use]
    pub const fn where_span(mut self, span_id: SpanId) -> Self {
        self.span_id = Some(span_id);
        self
    }

    /// Filters entries whose `parent_span_id == Some(parent_span_id)` (direct child spans).
    #[must_use]
    pub const fn where_parent_span(mut self, parent_span_id: SpanId) -> Self {
        self.parent_span_id = Some(parent_span_id);
        self
    }

    /// Orders matching entries newest-first (`seq DESC`).
    #[must_use]
    pub const fn order_desc(mut self) -> Self {
        self.descending = true;
        self
    }

    /// Skips the first `count` matching entries.
    #[must_use]
    pub const fn skip(mut self, count: usize) -> Self {
        self.skip = count;
        self
    }

    /// Caps the number of returned entries.
    #[must_use]
    pub const fn take(mut self, limit: usize) -> Self {
        self.take = Some(limit);
        self
    }

    fn has_event_filter(&self) -> bool {
        self.action_prefix.is_some()
            || self.actor_user.is_some()
            || self.trace_id.is_some()
            || self.span_id.is_some()
            || self.parent_span_id.is_some()
    }

    fn evaluate(&self, entry: SignedAuditEntry) -> Result<Outcome, ScoreError> {
        if self.min_severity.is_some_and(|min| entry.severity < min)
            || self.since_ms.is_some_and(|min| entry.timestamp_ms < min)
            || self.until_ms.is_some_and(|max| entry.timestamp_ms > max)
            || self.since_seq.is_some_and(|min| entry.seq < min)
        {
            return Ok(Outcome::NoMatch);
        }

        let has_event_filter = self.has_event_filter();
        let event = if has_event_filter || self.decryption_key.is_some() {
            match entry.open_event(self.decryption_key) {
                Ok(ev) => Some(ev),
                Err(ScoreError::Config(_)) if !has_event_filter => None,
                // An event filter over encrypted entries without a key is a caller mistake.
                Err(err @ ScoreError::Config(_)) => return Err(err),
                Err(_) => return Ok(Outcome::Unreadable),
            }
        } else if entry.payload_mode == AuditPayloadMode::PlaintextOptIn {
            match entry.open_event(None) {
                Ok(ev) => Some(ev),
                Err(_) => return Ok(Outcome::Unreadable),
            }
        } else {
            None
        };

        if has_event_filter {
            let Some(ev) = event.as_ref() else {
                return Ok(Outcome::NoMatch);
            };
            if self
                .action_prefix
                .as_ref()
                .is_some_and(|prefix| !ev.action.starts_with(prefix.as_str()))
                || self.actor_user.is_some_and(|a| ev.actor_user != Some(a))
                || self.trace_id.is_some_and(|t| ev.trace_id != Some(t))
                || self.span_id.is_some_and(|s| ev.span_id != Some(s))
                || self
                    .parent_span_id
                    .is_some_and(|p| ev.parent_span_id != Some(p))
            {
                return Ok(Outcome::NoMatch);
            }
        }
        Ok(Outcome::Matched(Box::new(AuditRecord { entry, event })))
    }

    /// Examines one entry; returns `false` when the scan must stop.
    fn consider(&self, entry: SignedAuditEntry, scan: &mut Scan) -> Result<bool, ScoreError> {
        // Cold and hot storage can briefly hold the same entry; each is examined once.
        if scan.last_seq.is_some_and(|last| {
            if self.descending {
                entry.seq >= last
            } else {
                entry.seq <= last
            }
        }) {
            return Ok(true);
        }
        scan.last_seq = Some(entry.seq);
        if scan.result.scanned_entries >= self.max_scan {
            scan.result.truncated = true;
            return Ok(false);
        }
        scan.result.scanned_entries += 1;
        match self.evaluate(entry)? {
            Outcome::Matched(record) if scan.to_skip > 0 => {
                drop(record);
                scan.to_skip -= 1;
            }
            Outcome::Matched(record) => {
                scan.result.records.push(*record);
                if scan.result.records.len() >= scan.take {
                    return Ok(false);
                }
            }
            Outcome::NoMatch => {}
            Outcome::Unreadable => scan.result.skipped_unreadable += 1,
        }
        Ok(true)
    }

    fn scan_hot(&self, mut from_seq: u64, scan: &mut Scan) -> Result<bool, ScoreError> {
        let mut to_seq = u64::MAX;
        loop {
            let page = self.store.list_entries_range(
                self.opus_id,
                self.octave_id,
                from_seq,
                to_seq,
                self.descending,
                SCAN_PAGE,
            )?;
            let full_page = page.len() >= SCAN_PAGE;
            let Some(edge) = page.last().map(|e| e.seq) else {
                return Ok(true);
            };
            for entry in page {
                if !self.consider(entry, scan)? {
                    return Ok(false);
                }
            }
            if !full_page {
                return Ok(true);
            }
            if self.descending {
                if edge <= from_seq {
                    return Ok(true);
                }
                to_seq = edge - 1;
            } else {
                let Some(next) = edge.checked_add(1) else {
                    return Ok(true);
                };
                from_seq = next;
            }
        }
    }

    /// Executes the query, returning the matching records together with how much of the log
    /// was examined, how many entries could not be opened, and whether the scan was cut short.
    ///
    /// An entry whose payload cannot be opened is skipped and counted, not treated as an error.
    /// The one exception is an event filter used without a decryption key over encrypted
    /// entries, which fails with [`ScoreError::Config`].
    pub fn run(self) -> Result<AuditQueryResult, ScoreError> {
        let mut scan = Scan {
            result: AuditQueryResult::default(),
            to_skip: self.skip,
            take: self.take.unwrap_or(usize::MAX),
            last_seq: None,
        };
        if scan.take == 0 {
            return Ok(scan.result);
        }
        let min_seq = self.since_seq.unwrap_or(0);

        let mut cold_entries: Vec<SignedAuditEntry> = Vec::new();
        if let Some(cold) = &self.cold {
            let loaded =
                load_verified_bundles(cold.store, self.opus_id, self.octave_id, &cold.resolve_vk)?;
            scan.result.cold_searched = true;
            scan.result.rejected_cold_bundles = loaded.rejected.len() + loaded.unreadable;
            cold_entries = loaded
                .bundles
                .into_iter()
                .flat_map(|b| b.entries)
                .filter(|e| e.seq >= min_seq)
                .collect();
        }

        if self.descending {
            if self.scan_hot(min_seq, &mut scan)? {
                for entry in cold_entries.into_iter().rev() {
                    if !self.consider(entry, &mut scan)? {
                        break;
                    }
                }
            }
        } else {
            let mut proceed = true;
            for entry in cold_entries {
                if !self.consider(entry, &mut scan)? {
                    proceed = false;
                    break;
                }
            }
            if proceed {
                self.scan_hot(min_seq, &mut scan)?;
            }
        }
        Ok(scan.result)
    }

    /// Executes the query and returns matching [`AuditRecord`]s (see [`Self::run`] for the
    /// scan details this shorthand discards).
    pub fn to_vec(self) -> Result<Vec<AuditRecord>, ScoreError> {
        Ok(self.run()?.records)
    }

    /// Returns the first matching [`AuditRecord`], or `Ok(None)`.
    pub fn first_or_default(self) -> Result<Option<AuditRecord>, ScoreError> {
        Ok(self.take(1).to_vec()?.into_iter().next())
    }

    /// Counts all matching entries (ignoring `skip`/`take`).
    pub fn count(mut self) -> Result<usize, ScoreError> {
        self.skip = 0;
        self.take = None;
        Ok(self.to_vec()?.len())
    }

    /// Returns `true` if at least one entry matches the query.
    pub fn any(self) -> Result<bool, ScoreError> {
        Ok(self.first_or_default()?.is_some())
    }

    /// Filters to `trace_id` (in ascending chronological order) and computes its [`TraceSummary`].
    ///
    /// Entries already compacted out of hot storage are only included when
    /// [`Self::with_cold_bundles`] was used; [`TraceSummary::possibly_incomplete`] is set when
    /// the root span's start was not found or the scan could not cover everything.
    pub fn trace_summary(mut self, trace_id: TraceId) -> Result<Option<TraceSummary>, ScoreError> {
        self.trace_id = Some(trace_id);
        self.descending = false;
        self.skip = 0;
        self.take = None;
        let result = self.run()?;
        let mut summary = summarize_trace(&result.records);
        if let Some(summary) = summary.as_mut() {
            summary.possibly_incomplete |= result.truncated
                || result.skipped_unreadable > 0
                || result.rejected_cold_bundles > 0;
        }
        Ok(summary)
    }
}
