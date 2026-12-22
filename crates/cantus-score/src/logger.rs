//! Fluent [`ScoreLogger`] pipeline fanning signed, hash-chained audit entries out
//! to any number of pluggable [`AuditSink`]s.

use std::sync::{Arc, Mutex};

use cantus_fermata::{EpochKey, KeyId, SigningKeyPair, VerifyingKey};
use cantus_tonic::secret::ct_eq;
use cantus_tonic::{OctaveId, OpusId, TraceId};

#[cfg(not(target_arch = "wasm32"))]
use crate::async_sink::{AsyncAuditSink, BackpressurePolicy};
use crate::domain::{AuditEvent, AuditSeverity, ChainAnchor, SignedAuditEntry};
use crate::error::ScoreError;
use crate::retention::{RetentionPolicy, RetentionReport, execute_retention_with_keys};
use crate::sinks::{AuditSink, ColdBundleStore, HotAuditStore};
use crate::trace::{AuditTrace, AuditTraceBuilder, TraceContext, bound_trace_event};

/// Verified head of a stored chain plus the `(seq, hash)` its checkpoint covers.
struct StoredHead {
    tip: (u64, [u8; 32]),
    checkpoint_tip: (u64, [u8; 32]),
    /// Timestamp of the newest stored entry (`0` when no entry is left in hot storage).
    tip_timestamp_ms: u64,
}

/// Reads the head of `store` and verifies it before a logger continues the chain from it: the
/// latest checkpoint's signature, the newest entry's hash and signature, and that entry's link
/// to its predecessor (the previous entry, or the checkpoint when it is the first hot entry).
fn verified_stored_head<H: HotAuditStore>(
    store: &H,
    opus_id: OpusId,
    octave_id: OctaveId,
    resolve_vk: impl Fn(KeyId) -> Option<VerifyingKey>,
) -> Result<StoredHead, ScoreError> {
    let mut checkpoint_tip = (0u64, [0u8; 32]);
    if let Some(cp) = store.latest_checkpoint(opus_id, octave_id)? {
        let vk = resolve_vk(cp.signer_key_id).ok_or_else(|| {
            ScoreError::ChainIntegrityViolation("unknown checkpoint signing key".to_owned())
        })?;
        cp.verify(&vk)?;
        checkpoint_tip = (cp.end_seq, cp.end_hash);
    }
    let verify_entry = |entry: &SignedAuditEntry| {
        if entry.opus_id != opus_id || entry.octave_id != octave_id {
            return Err(ScoreError::ChainIntegrityViolation(format!(
                "stored entry {} belongs to another log",
                entry.seq
            )));
        }
        let vk = resolve_vk(entry.signer_key_id).ok_or_else(|| {
            ScoreError::ChainIntegrityViolation(format!(
                "unknown signer key for entry {}",
                entry.seq
            ))
        })?;
        entry.verify(&vk)
    };

    let newest = store.list_entries_range(opus_id, octave_id, 0, u64::MAX, true, 2)?;
    let Some(last) = newest.first() else {
        return Ok(StoredHead {
            tip: checkpoint_tip,
            checkpoint_tip,
            tip_timestamp_ms: 0,
        });
    };
    verify_entry(last)?;
    if last.seq <= checkpoint_tip.0 {
        // Rows an interrupted compaction left behind; the checkpoint already covers them.
        if last.seq == checkpoint_tip.0 && !ct_eq(&last.entry_hash, &checkpoint_tip.1) {
            return Err(ScoreError::ChainIntegrityViolation(format!(
                "stored entry {} conflicts with the signed checkpoint",
                last.seq
            )));
        }
        return Ok(StoredHead {
            tip: checkpoint_tip,
            checkpoint_tip,
            tip_timestamp_ms: last.timestamp_ms,
        });
    }
    let predecessor = match newest.get(1) {
        Some(prev) if prev.seq > checkpoint_tip.0 => {
            verify_entry(prev)?;
            (prev.seq, prev.entry_hash)
        }
        _ => checkpoint_tip,
    };
    if last.seq != predecessor.0.saturating_add(1) || !ct_eq(&last.prev_hash, &predecessor.1) {
        return Err(ScoreError::ChainIntegrityViolation(format!(
            "stored entry {} is not linked to its predecessor",
            last.seq
        )));
    }
    Ok(StoredHead {
        tip: (last.seq, last.entry_hash),
        checkpoint_tip,
        tip_timestamp_ms: last.timestamp_ms,
    })
}

enum PayloadSecurity {
    Unconfigured,
    Encrypted(EpochKey),
    PlaintextOptIn,
}

/// Fluent builder for [`ScoreLogger`].
pub struct ScoreLoggerBuilder {
    opus_id: OpusId,
    octave_id: OctaveId,
    signer: SigningKeyPair,
    min_severity: AuditSeverity,
    security: PayloadSecurity,
    sinks: Vec<Arc<dyn AuditSink>>,
    #[cfg(not(target_arch = "wasm32"))]
    async_sinks: Vec<Arc<AsyncAuditSink>>,
    retention: RetentionPolicy,
    /// `(seq, entry_hash, timestamp_ms)` of the entry the chain continues from.
    initial_tip: (u64, [u8; 32], u64),
    trusted_signers: Vec<VerifyingKey>,
}

impl ScoreLoggerBuilder {
    /// Registers an additional key whose signatures this logger accepts when it verifies stored
    /// entries (on resume and during [`ScoreLogger::compact_and_prune`]): a per-actor key used
    /// with [`ScoreLogger::log_signed_by`], or a previous authority key after a rotation.
    #[must_use]
    pub fn with_trusted_signer(mut self, verifying_key: VerifyingKey) -> Self {
        self.trusted_signers.push(verifying_key);
        self
    }

    fn resolve_key(&self, key_id: KeyId) -> Option<VerifyingKey> {
        let own = self.signer.verifying_key();
        if own.key_id() == key_id {
            return Some(own);
        }
        self.trusted_signers
            .iter()
            .copied()
            .find(|vk| vk.key_id() == key_id)
    }

    /// Sets the minimum [`AuditSeverity`] recorded (events below this threshold are skipped).
    #[must_use]
    pub const fn minimum_severity(mut self, level: AuditSeverity) -> Self {
        self.min_severity = level;
        self
    }

    /// Configures default hostile-cloud `Fermata` encryption using `audit_key`.
    #[must_use]
    pub fn encrypted_with(mut self, audit_key: EpochKey) -> Self {
        self.security = PayloadSecurity::Encrypted(audit_key);
        self
    }

    /// Explicitly opts into plaintext audit payloads (e.g., for trusted self-hosted home ops).
    #[must_use]
    pub fn allow_plaintext_opt_in(mut self) -> Self {
        self.security = PayloadSecurity::PlaintextOptIn;
        self
    }

    /// Adds a pluggable [`AuditSink`] to the fan-out pipeline (chainable for multiple sinks).
    #[must_use]
    pub fn write_to(mut self, sink: Arc<dyn AuditSink>) -> Self {
        self.sinks.push(sink);
        self
    }

    /// Wraps `sink` in a non-blocking [`AsyncAuditSink`] inline inside the fluent pipeline,
    /// automatically tracked by [`ScoreLogger::flush`] and [`ScoreLogger::close_and_flush`].
    #[cfg(not(target_arch = "wasm32"))]
    #[must_use]
    pub fn write_to_async(
        mut self,
        sink: Arc<dyn AuditSink>,
        capacity: usize,
        policy: BackpressurePolicy,
    ) -> Self {
        let wrapped = Arc::new(AsyncAuditSink::new(sink, capacity, policy));
        self.sinks.push(Arc::clone(&wrapped) as Arc<dyn AuditSink>);
        self.async_sinks.push(wrapped);
        self
    }

    /// Resumes the chain from an existing [`HotAuditStore`]'s persisted head.
    ///
    /// The head is verified first: the latest checkpoint's signature, and the newest entry's
    /// hash, signature, and link to its predecessor, using this logger's own key plus any
    /// [`Self::with_trusted_signer`] keys (register those before calling this). Resuming fails
    /// rather than extending a head that does not verify.
    ///
    /// This cannot notice that the newest entries were removed: a truncated chain still ends in
    /// a validly signed entry. Detecting truncation requires an anchor kept outside the
    /// database; see [`Self::resume_with_anchor`].
    pub fn resume_from<H: HotAuditStore>(mut self, store: &H) -> Result<Self, ScoreError> {
        let head = verified_stored_head(store, self.opus_id, self.octave_id, |kid| {
            self.resolve_key(kid)
        })?;
        self.initial_tip = (head.tip.0, head.tip.1, head.tip_timestamp_ms);
        Ok(self)
    }

    /// Resumes like [`Self::resume_from`], and additionally requires the stored chain to contain
    /// the head recorded in `expected` (from [`ScoreLogger::head_anchor`]).
    ///
    /// Fails with [`ScoreError::RollbackDetected`] when the stored head is behind the anchor, and
    /// with [`ScoreError::ChainIntegrityViolation`] when the entry at the anchored sequence
    /// number has a different hash or is missing. A stored head ahead of the anchor is accepted
    /// when the anchored entry is still part of the chain.
    ///
    /// The anchor only protects against truncation if the application stores it somewhere an
    /// attacker with write access to the audit database cannot also rewrite (for example the OS
    /// keystore or a remote service), and refreshes it after logging.
    pub fn resume_with_anchor<H: HotAuditStore>(
        mut self,
        store: &H,
        expected: ChainAnchor,
    ) -> Result<Self, ScoreError> {
        let head = verified_stored_head(store, self.opus_id, self.octave_id, |kid| {
            self.resolve_key(kid)
        })?;
        if head.tip.0 < expected.seq {
            return Err(ScoreError::RollbackDetected {
                expected_min_seq: expected.seq,
                observed_seq: head.tip.0,
            });
        }
        let stored_hash = if head.tip.0 == expected.seq {
            Some(head.tip.1)
        } else if head.checkpoint_tip.0 == expected.seq {
            Some(head.checkpoint_tip.1)
        } else if expected.seq > head.checkpoint_tip.0 {
            let found = store.list_entries_range(
                self.opus_id,
                self.octave_id,
                expected.seq,
                expected.seq,
                false,
                1,
            )?;
            Some(found.first().map(|e| e.entry_hash).ok_or_else(|| {
                ScoreError::ChainIntegrityViolation(format!(
                    "anchored entry {} is missing from the stored chain",
                    expected.seq
                ))
            })?)
        } else {
            // Already compacted behind the signed checkpoint; nothing left to compare.
            None
        };
        if stored_hash.is_some_and(|h| !ct_eq(&h, &expected.hash)) {
            return Err(ScoreError::ChainIntegrityViolation(format!(
                "stored chain differs from the anchor at seq {}",
                expected.seq
            )));
        }
        self.initial_tip = (head.tip.0, head.tip.1, head.tip_timestamp_ms);
        Ok(self)
    }

    /// Configures tiered retention & cold-bundle compaction rules.
    #[must_use]
    pub const fn with_retention(mut self, policy: RetentionPolicy) -> Self {
        self.retention = policy;
        self
    }

    /// Builds the [`ScoreLogger`], failing closed if neither encryption nor explicit plaintext
    /// opt-in was selected.
    pub fn build(self) -> Result<ScoreLogger, ScoreError> {
        let encrypt_key = match self.security {
            PayloadSecurity::Encrypted(ek) => Some(ek),
            PayloadSecurity::PlaintextOptIn => None,
            PayloadSecurity::Unconfigured => {
                return Err(ScoreError::Config(
                    "configure either encrypted_with(...) or allow_plaintext_opt_in()".to_owned(),
                ));
            }
        };
        Ok(ScoreLogger {
            opus_id: self.opus_id,
            octave_id: self.octave_id,
            default_signer: self.signer,
            min_severity: self.min_severity,
            encrypt_key,
            sinks: self.sinks,
            #[cfg(not(target_arch = "wasm32"))]
            async_sinks: self.async_sinks,
            retention: self.retention,
            tip: Mutex::new(self.initial_tip),
            trusted_signers: self.trusted_signers,
        })
    }
}

/// Thread-safe, tamper-evident cryptographic audit logger.
pub struct ScoreLogger {
    opus_id: OpusId,
    octave_id: OctaveId,
    default_signer: SigningKeyPair,
    min_severity: AuditSeverity,
    encrypt_key: Option<EpochKey>,
    sinks: Vec<Arc<dyn AuditSink>>,
    #[cfg(not(target_arch = "wasm32"))]
    async_sinks: Vec<Arc<AsyncAuditSink>>,
    retention: RetentionPolicy,
    /// `(seq, entry_hash, timestamp_ms)` of the newest entry in the chain.
    tip: Mutex<(u64, [u8; 32], u64)>,
    trusted_signers: Vec<VerifyingKey>,
}

impl ScoreLogger {
    /// Whether this logger has one direct destination accepting informational
    /// events for this scope. Its sink must acknowledge writes synchronously.
    pub fn supports_delivery(&self, opus: OpusId, octave: OctaveId) -> bool {
        #[cfg(not(target_arch = "wasm32"))]
        if !self.async_sinks.is_empty() {
            return false;
        }
        self.opus_id == opus
            && self.octave_id == octave
            && matches!(self.sinks.as_slice(), [sink] if sink.acknowledges_delivery())
            && self.min_severity <= AuditSeverity::Info
    }

    /// Starts a fluent [`ScoreLoggerBuilder`] scoped to `(opus_id, octave_id)`.
    pub fn builder(
        opus_id: OpusId,
        octave_id: OctaveId,
        default_signer: SigningKeyPair,
    ) -> ScoreLoggerBuilder {
        ScoreLoggerBuilder {
            opus_id,
            octave_id,
            signer: default_signer,
            min_severity: AuditSeverity::Info,
            security: PayloadSecurity::Unconfigured,
            sinks: Vec::new(),
            #[cfg(not(target_arch = "wasm32"))]
            async_sinks: Vec::new(),
            retention: RetentionPolicy::default(),
            initial_tip: (0, [0u8; 32], 0),
            trusted_signers: Vec::new(),
        }
    }

    /// Returns the current chain head as a small serialisable [`ChainAnchor`].
    ///
    /// Persist it outside the audit database and pass it to
    /// [`ScoreLoggerBuilder::resume_with_anchor`] on the next start to detect tail truncation.
    pub fn head_anchor(&self) -> Result<ChainAnchor, ScoreError> {
        let tip = self
            .tip
            .lock()
            .map_err(|_| ScoreError::Storage("logger tip lock poisoned".to_owned()))?;
        Ok(ChainAnchor {
            seq: tip.0,
            hash: tip.1,
        })
    }

    pub(crate) const fn minimum_severity(&self) -> AuditSeverity {
        self.min_severity
    }

    /// Writes a span bookend event with the default signer, bypassing the severity filter.
    pub(crate) fn write_bookend(
        &self,
        event: &AuditEvent,
        now_ms: u64,
    ) -> Result<SignedAuditEntry, ScoreError> {
        self.write_event(event, &self.default_signer, now_ms)
    }

    /// Returns the default signer's public `Ed25519` [`VerifyingKey`].
    pub fn verifying_key(&self) -> VerifyingKey {
        self.default_signer.verifying_key()
    }

    /// Returns the active [`RetentionPolicy`].
    pub const fn retention_policy(&self) -> RetentionPolicy {
        self.retention
    }

    /// Logs an [`AuditEvent`] signed by the logger's default authority key, fanning out to all sinks.
    ///
    /// Returns `Ok(None)` when `event.severity < minimum_severity`. A span bookend marker on
    /// `event` ([`AuditEvent::bookend`]) is dropped: only the trace API writes bookends.
    ///
    /// Recorded timestamps never decrease along the chain: when `now_ms` is earlier than the
    /// previous entry's timestamp (for example after the system clock was set back), the entry
    /// records the previous entry's timestamp instead. After resuming from a store whose entries
    /// have all been compacted into cold bundles, the first new entry uses `now_ms` as given.
    pub fn log(
        &self,
        event: &AuditEvent,
        now_ms: u64,
    ) -> Result<Option<SignedAuditEntry>, ScoreError> {
        self.log_signed_by(event, &self.default_signer, now_ms)
    }

    /// Shorthand logging a `Debug`-level audit action.
    pub fn debug(
        &self,
        action: impl Into<String>,
        now_ms: u64,
    ) -> Result<Option<SignedAuditEntry>, ScoreError> {
        self.log(&AuditEvent::new(AuditSeverity::Debug, action), now_ms)
    }

    /// Shorthand logging an `Info`-level audit action.
    pub fn info(
        &self,
        action: impl Into<String>,
        now_ms: u64,
    ) -> Result<Option<SignedAuditEntry>, ScoreError> {
        self.log(&AuditEvent::new(AuditSeverity::Info, action), now_ms)
    }

    /// Shorthand logging a `Notice`-level audit action.
    pub fn notice(
        &self,
        action: impl Into<String>,
        now_ms: u64,
    ) -> Result<Option<SignedAuditEntry>, ScoreError> {
        self.log(&AuditEvent::new(AuditSeverity::Notice, action), now_ms)
    }

    /// Shorthand logging a `Warning`-level audit action.
    pub fn warn(
        &self,
        action: impl Into<String>,
        now_ms: u64,
    ) -> Result<Option<SignedAuditEntry>, ScoreError> {
        self.log(&AuditEvent::new(AuditSeverity::Warning, action), now_ms)
    }

    /// Shorthand logging a `Critical`-level audit action.
    pub fn critical(
        &self,
        action: impl Into<String>,
        now_ms: u64,
    ) -> Result<Option<SignedAuditEntry>, ScoreError> {
        self.log(&AuditEvent::new(AuditSeverity::Critical, action), now_ms)
    }

    /// Starts a fluent [`AuditTraceBuilder`] for a new root trace with automatic
    /// `<name>.started` / `<name>.completed` (or `.failed`) bookend events.
    pub fn trace(&self, name: impl Into<String>) -> AuditTraceBuilder<'_> {
        AuditTraceBuilder::new_root(self, name)
    }

    /// Shorthand that immediately starts a new root [`AuditTrace`] and emits `<name>.started`.
    pub fn start_trace(
        &self,
        name: impl Into<String>,
        now_ms: u64,
    ) -> Result<AuditTrace<'_>, ScoreError> {
        self.trace(name).start(now_ms)
    }

    /// Starts a fluent [`AuditTraceBuilder`] attached to an existing [`TraceId`] (e.g., received
    /// from another service, worker, or device). The new span is a child of that trace's root
    /// span, never a second root.
    pub fn attach_trace(
        &self,
        trace_id: TraceId,
        name: impl Into<String>,
    ) -> AuditTraceBuilder<'_> {
        AuditTraceBuilder::attach_trace(self, trace_id, name)
    }

    /// Starts a fluent [`AuditTraceBuilder`] for a nested child span under a [`TraceContext`]
    /// passed from another thread, task, or process. The acting user and device carried by
    /// `parent` are inherited.
    pub fn attach_span(
        &self,
        parent: TraceContext,
        name: impl Into<String>,
    ) -> AuditTraceBuilder<'_> {
        AuditTraceBuilder::child_of(self, parent, name)
    }

    /// Flushes all background sinks registered via [`ScoreLoggerBuilder::write_to_async`].
    pub fn flush(&self) -> Result<(), ScoreError> {
        #[cfg(not(target_arch = "wasm32"))]
        for sink in &self.async_sinks {
            sink.flush()?;
        }
        Ok(())
    }

    /// Flushes and cleanly shuts down all background sinks registered via
    /// [`ScoreLoggerBuilder::write_to_async`].
    pub fn close_and_flush(&self) -> Result<(), ScoreError> {
        #[cfg(not(target_arch = "wasm32"))]
        for sink in &self.async_sinks {
            sink.close_and_flush()?;
        }
        Ok(())
    }

    /// Logs an [`AuditEvent`] signed directly by an acting user or admin's own [`SigningKeyPair`]
    /// (preventing even a compromised server from forging user-initiated sovereignty actions).
    pub fn log_signed_by(
        &self,
        event: &AuditEvent,
        actor_signer: &SigningKeyPair,
        now_ms: u64,
    ) -> Result<Option<SignedAuditEntry>, ScoreError> {
        if event.severity < self.min_severity {
            return Ok(None);
        }
        if event.bookend.is_some() {
            // Span bookend markers decide a trace's status, so only the trace API writes them
            // (through `write_bookend`); a decoded or re-logged event loses its marker here.
            let mut cleared = event.clone();
            cleared.bookend = None;
            return self.write_event(&cleared, actor_signer, now_ms).map(Some);
        }
        self.write_event(event, actor_signer, now_ms).map(Some)
    }

    fn write_event(
        &self,
        event: &AuditEvent,
        actor_signer: &SigningKeyPair,
        now_ms: u64,
    ) -> Result<SignedAuditEntry, ScoreError> {
        let bounded;
        let event = if event.trace_id.is_some() {
            bounded = bound_trace_event(event)?;
            &bounded
        } else {
            event
        };

        let mut tip_guard = self
            .tip
            .lock()
            .map_err(|_| ScoreError::Storage("logger tip lock poisoned".to_owned()))?;
        let next_seq = tip_guard.0.saturating_add(1);
        let prev_hash = tip_guard.1;
        // Timestamps never decrease along the chain, so a clock set back cannot place an entry
        // before its predecessor (retention orders and expires the archive by these timestamps).
        let timestamp_ms = now_ms.max(tip_guard.2);

        let entry = SignedAuditEntry::create(
            next_seq,
            self.opus_id,
            self.octave_id,
            timestamp_ms,
            prev_hash,
            event,
            self.encrypt_key.as_ref(),
            actor_signer,
        )?;

        let mut succeeded_sinks = 0usize;
        let mut failed_sink_indices = Vec::new();
        let mut first_err: Option<ScoreError> = None;
        for (sink_idx, sink) in self.sinks.iter().enumerate() {
            match sink.write_entry(&entry) {
                Ok(()) => succeeded_sinks += 1,
                Err(err) => {
                    failed_sink_indices.push(sink_idx);
                    if first_err.is_none() {
                        first_err = Some(err);
                    }
                }
            }
        }

        // Advance the chain tip whenever zero sinks exist or at least one sink accepted `entry`
        // so subsequent events never fork or collide on `entry.seq` after a partial fan-out error.
        if self.sinks.is_empty() || succeeded_sinks > 0 {
            *tip_guard = (entry.seq, entry.entry_hash, entry.timestamp_ms);
        }
        drop(tip_guard);
        if let Some(err) = first_err {
            if succeeded_sinks > 0 {
                let failed_sinks = failed_sink_indices.len();
                return Err(ScoreError::PartialWrite {
                    entry: Box::new(entry),
                    succeeded_sinks,
                    failed_sinks,
                    failed_sink_indices,
                    cause: Box::new(err),
                });
            }
            return Err(err);
        }
        Ok(entry)
    }

    /// Executes tiered retention (`Hot -> Cold Bundles -> Hard Expiry` + optional signed thinning)
    /// signed by this logger's authority key.
    ///
    /// Stored entries, checkpoints, and bundles are accepted when signed by this logger's key or
    /// a key registered with [`ScoreLoggerBuilder::with_trusted_signer`].
    pub fn compact_and_prune<H: HotAuditStore, C: ColdBundleStore>(
        &self,
        hot: &H,
        cold: &C,
        now_ms: u64,
    ) -> Result<RetentionReport, ScoreError> {
        self.compact_and_prune_with_keys(hot, cold, |_| None, now_ms)
    }

    /// Like [`Self::compact_and_prune`], additionally resolving signer keys through `resolve_vk`
    /// (for example a directory of per-user verifying keys).
    pub fn compact_and_prune_with_keys<H: HotAuditStore, C: ColdBundleStore>(
        &self,
        hot: &H,
        cold: &C,
        resolve_vk: impl Fn(KeyId) -> Option<VerifyingKey>,
        now_ms: u64,
    ) -> Result<RetentionReport, ScoreError> {
        execute_retention_with_keys(
            self.retention,
            self.opus_id,
            self.octave_id,
            hot,
            cold,
            &self.default_signer,
            |kid| {
                self.trusted_signers
                    .iter()
                    .copied()
                    .find(|vk| vk.key_id() == kid)
                    .or_else(|| resolve_vk(kid))
            },
            now_ms,
        )
    }
}
