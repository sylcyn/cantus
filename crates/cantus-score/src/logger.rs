//! Fluent [`ScoreLogger`] pipeline fanning signed, hash-chained audit entries out
//! to any number of pluggable [`AuditSink`]s.

use std::sync::{Arc, Mutex};

use cantus_fermata::{EpochKey, SigningKeyPair, VerifyingKey};
use cantus_tonic::{OctaveId, OpusId, TraceId};

#[cfg(not(target_arch = "wasm32"))]
use crate::async_sink::{AsyncAuditSink, BackpressurePolicy};
use crate::domain::{AuditEvent, AuditSeverity, SignedAuditEntry};
use crate::error::ScoreError;
use crate::retention::{RetentionPolicy, RetentionReport, execute_retention};
use crate::sinks::{AuditSink, ColdBundleStore, HotAuditStore};
use crate::trace::{AuditTrace, AuditTraceBuilder, TraceContext};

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
    initial_tip: (u64, [u8; 32]),
}

impl ScoreLoggerBuilder {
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

    /// Resumes the chain from an existing [`HotAuditStore`]'s persisted tip `(seq, hash)`.
    pub fn resume_from<H: HotAuditStore>(mut self, store: &H) -> Result<Self, ScoreError> {
        self.initial_tip = store.latest_tip(self.opus_id, self.octave_id)?;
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
    tip: Mutex<(u64, [u8; 32])>,
}

impl ScoreLogger {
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
            initial_tip: (0, [0u8; 32]),
        }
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
    /// Returns `Ok(None)` when `event.severity < minimum_severity`.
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
    #[must_use]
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
    /// from another service, worker, or device).
    #[must_use]
    pub fn attach_trace(
        &self,
        trace_id: TraceId,
        name: impl Into<String>,
    ) -> AuditTraceBuilder<'_> {
        AuditTraceBuilder::attach_trace(self, trace_id, name)
    }

    /// Starts a fluent [`AuditTraceBuilder`] for a nested child span under a [`TraceContext`]
    /// passed from another thread, task, or process.
    #[must_use]
    pub fn attach_span(
        &self,
        parent: TraceContext,
        name: impl Into<String>,
    ) -> AuditTraceBuilder<'_> {
        AuditTraceBuilder::child_of(self, parent, name, None, None)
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

        let mut tip_guard = self
            .tip
            .lock()
            .map_err(|_| ScoreError::Storage("logger tip lock poisoned".to_owned()))?;
        let next_seq = tip_guard.0.saturating_add(1);
        let prev_hash = tip_guard.1;

        let entry = SignedAuditEntry::create(
            next_seq,
            self.opus_id,
            self.octave_id,
            now_ms,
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
            *tip_guard = (entry.seq, entry.entry_hash);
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
        Ok(Some(entry))
    }

    /// Executes tiered retention (`Hot -> Cold Bundles -> Hard Expiry` + optional signed thinning)
    /// signed by this logger's authority key.
    pub fn compact_and_prune<H: HotAuditStore, C: ColdBundleStore>(
        &self,
        hot: &H,
        cold: &C,
        now_ms: u64,
    ) -> Result<RetentionReport, ScoreError> {
        execute_retention(
            self.retention,
            self.opus_id,
            self.octave_id,
            hot,
            cold,
            &self.default_signer,
            now_ms,
        )
    }
}
