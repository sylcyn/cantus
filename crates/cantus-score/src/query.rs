//! Fluent [`AuditQuery`] builder over any [`HotAuditStore`].

use cantus_fermata::EpochKey;
use cantus_tonic::{OctaveId, OpusId, SpanId, TraceId, UserId};

use crate::domain::{AuditEvent, AuditSeverity, SignedAuditEntry};
use crate::error::ScoreError;
use crate::sinks::HotAuditStore;
use crate::trace::{TraceSummary, summarize_trace};

/// Result item yielded by [`AuditQuery`] containing the signed wire entry and optionally its
/// decrypted/decoded [`AuditEvent`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditRecord {
    /// Tamper-evident signed audit ledger entry.
    pub entry: SignedAuditEntry,
    /// Decrypted (or plaintext opt-in) event payload when an `EpochKey` is supplied or entry is plaintext.
    pub event: Option<AuditEvent>,
}

/// Fluent query builder over a [`HotAuditStore`] scoped to `(OpusId, OctaveId)`.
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
        }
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

    /// Executes the query and returns matching [`AuditRecord`]s.
    pub fn to_vec(self) -> Result<Vec<AuditRecord>, ScoreError> {
        let mut entries = self.store.list_entries(self.opus_id, self.octave_id)?;
        if self.descending {
            entries.reverse();
        }

        let has_event_filter = self.action_prefix.is_some()
            || self.actor_user.is_some()
            || self.trace_id.is_some()
            || self.span_id.is_some()
            || self.parent_span_id.is_some();
        let needs_event = has_event_filter || self.decryption_key.is_some();

        let mut matched = Vec::new();
        for entry in entries {
            if let Some(min_sev) = self.min_severity
                && entry.severity < min_sev
            {
                continue;
            }
            if let Some(min_ts) = self.since_ms
                && entry.timestamp_ms < min_ts
            {
                continue;
            }
            if let Some(max_ts) = self.until_ms
                && entry.timestamp_ms > max_ts
            {
                continue;
            }
            if let Some(min_seq) = self.since_seq
                && entry.seq < min_seq
            {
                continue;
            }

            let event = if needs_event {
                match entry.open_event(self.decryption_key) {
                    Ok(ev) => Some(ev),
                    Err(ScoreError::Config(_)) if !has_event_filter => None,
                    Err(err) => return Err(err),
                }
            } else if entry.payload_mode == crate::domain::AuditPayloadMode::PlaintextOptIn {
                Some(entry.open_event(None)?)
            } else {
                None
            };

            if let Some(ref prefix) = self.action_prefix
                && event
                    .as_ref()
                    .is_none_or(|ev| !ev.action.starts_with(prefix.as_str()))
            {
                continue;
            }
            if let Some(actor) = self.actor_user
                && event.as_ref().is_none_or(|ev| ev.actor_user != Some(actor))
            {
                continue;
            }
            if let Some(trace) = self.trace_id
                && event.as_ref().is_none_or(|ev| ev.trace_id != Some(trace))
            {
                continue;
            }
            if let Some(span) = self.span_id
                && event.as_ref().is_none_or(|ev| ev.span_id != Some(span))
            {
                continue;
            }
            if let Some(parent) = self.parent_span_id
                && event
                    .as_ref()
                    .is_none_or(|ev| ev.parent_span_id != Some(parent))
            {
                continue;
            }

            matched.push(AuditRecord { entry, event });
        }

        let iter = matched.into_iter().skip(self.skip);
        Ok(match self.take {
            Some(limit) => iter.take(limit).collect(),
            None => iter.collect(),
        })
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
    pub fn trace_summary(mut self, trace_id: TraceId) -> Result<Option<TraceSummary>, ScoreError> {
        self.trace_id = Some(trace_id);
        self.descending = false;
        self.skip = 0;
        self.take = None;
        let records = self.to_vec()?;
        Ok(summarize_trace(&records))
    }
}
