//! Correlated traces and nested spans for `cantus-score`.
//!
//! A trace correlates a sequence of audit events across a single logical job, session, or
//! multi-step operation via a shared [`TraceId`], while nested child spans link sub-tasks
//! via [`SpanId`] and `parent_span_id`.
//!
//! All trace and span identifiers are stored **inside** [`AuditEvent`] so that in default
//! `EncryptedFermata` mode untrusted storage and relays cannot correlate which entries belong
//! to the same operation.

use std::collections::{BTreeMap, BTreeSet};

use cantus_fermata::{SigningKeyPair, random_array};
use cantus_tonic::{DeviceId, SpanId, TraceId, UserId};

use crate::domain::{AuditEvent, AuditSeverity, SignedAuditEntry};
use crate::error::ScoreError;
use crate::logger::ScoreLogger;
use crate::query::AuditRecord;

/// Generates a fresh, non-nil CSPRNG 128-bit [`TraceId`].
pub fn generate_trace_id() -> Result<TraceId, ScoreError> {
    for _ in 0..4 {
        let id = TraceId::from_bytes(random_array::<16>()?);
        if !id.is_nil() {
            return Ok(id);
        }
    }
    Err(ScoreError::Config("CSPRNG produced nil TraceId".to_owned()))
}

/// Generates a fresh, non-nil CSPRNG 128-bit [`SpanId`].
pub fn generate_span_id() -> Result<SpanId, ScoreError> {
    for _ in 0..4 {
        let id = SpanId::from_bytes(random_array::<16>()?);
        if !id.is_nil() {
            return Ok(id);
        }
    }
    Err(ScoreError::Config("CSPRNG produced nil SpanId".to_owned()))
}

/// Serializable, copyable correlation context linking an event to a trace and span hierarchy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TraceContext {
    /// Shared trace identifier grouping the entire logical operation.
    pub trace_id: TraceId,
    /// Identifier of the current span within `trace_id`.
    pub span_id: SpanId,
    /// Parent span identifier when this span is nested inside another span (`None` for root).
    pub parent_span_id: Option<SpanId>,
}

impl TraceContext {
    /// Generates a new root [`TraceContext`] with fresh CSPRNG [`TraceId`] and [`SpanId`].
    pub fn new_root() -> Result<Self, ScoreError> {
        Ok(Self {
            trace_id: generate_trace_id()?,
            span_id: generate_span_id()?,
            parent_span_id: None,
        })
    }

    /// Creates a new root-level span attached to an existing [`TraceId`].
    pub fn for_trace(trace_id: TraceId) -> Result<Self, ScoreError> {
        if trace_id.is_nil() {
            return Err(ScoreError::Config("trace_id must not be nil".to_owned()));
        }
        Ok(Self {
            trace_id,
            span_id: generate_span_id()?,
            parent_span_id: None,
        })
    }

    /// Derives a nested child [`TraceContext`] whose `parent_span_id` is `Some(self.span_id)`.
    pub fn child(&self) -> Result<Self, ScoreError> {
        if self.trace_id.is_nil() || self.span_id.is_nil() {
            return Err(ScoreError::Config(
                "parent trace context must not contain nil identifiers".to_owned(),
            ));
        }
        Ok(Self {
            trace_id: self.trace_id,
            span_id: generate_span_id()?,
            parent_span_id: Some(self.span_id),
        })
    }
}

enum ContextMode {
    NewRoot,
    AttachTrace(TraceId),
    ChildOf(TraceContext),
}

/// Fluent builder for starting a root [`AuditTrace`] or nested child span.
///
/// Starting the trace automatically emits a `<name>.started` bookend event carrying the
/// trace/span identifiers and any configured actor, target, or attributes.
pub struct AuditTraceBuilder<'a> {
    logger: &'a ScoreLogger,
    name: String,
    mode: ContextMode,
    severity: AuditSeverity,
    actor_user: Option<UserId>,
    actor_device: Option<DeviceId>,
    target_kind: Option<String>,
    target_id: Option<String>,
    attributes: BTreeMap<String, String>,
}

impl<'a> AuditTraceBuilder<'a> {
    pub(crate) fn new_root(logger: &'a ScoreLogger, name: impl Into<String>) -> Self {
        Self {
            logger,
            name: name.into(),
            mode: ContextMode::NewRoot,
            severity: AuditSeverity::Info,
            actor_user: None,
            actor_device: None,
            target_kind: None,
            target_id: None,
            attributes: BTreeMap::new(),
        }
    }

    pub(crate) fn attach_trace(
        logger: &'a ScoreLogger,
        trace_id: TraceId,
        name: impl Into<String>,
    ) -> Self {
        Self {
            logger,
            name: name.into(),
            mode: ContextMode::AttachTrace(trace_id),
            severity: AuditSeverity::Info,
            actor_user: None,
            actor_device: None,
            target_kind: None,
            target_id: None,
            attributes: BTreeMap::new(),
        }
    }

    pub(crate) fn child_of(
        logger: &'a ScoreLogger,
        parent: TraceContext,
        name: impl Into<String>,
        actor_user: Option<UserId>,
        actor_device: Option<DeviceId>,
    ) -> Self {
        Self {
            logger,
            name: name.into(),
            mode: ContextMode::ChildOf(parent),
            severity: AuditSeverity::Info,
            actor_user,
            actor_device,
            target_kind: None,
            target_id: None,
            attributes: BTreeMap::new(),
        }
    }

    /// Sets the [`AuditSeverity`] used for the automatic `.started` and `.completed` bookends.
    #[must_use]
    pub const fn with_severity(mut self, severity: AuditSeverity) -> Self {
        self.severity = severity;
        self
    }

    /// Sets the default acting [`UserId`] stamped onto bookends and child events.
    #[must_use]
    pub const fn with_actor_user(mut self, user_id: UserId) -> Self {
        self.actor_user = Some(user_id);
        self
    }

    /// Sets the default acting [`DeviceId`] stamped onto bookends and child events.
    #[must_use]
    pub const fn with_actor_device(mut self, device_id: DeviceId) -> Self {
        self.actor_device = Some(device_id);
        self
    }

    /// Sets the target resource kind and identifier stamped onto the bookend events.
    #[must_use]
    pub fn with_target(mut self, kind: impl Into<String>, id: impl Into<String>) -> Self {
        self.target_kind = Some(kind.into());
        self.target_id = Some(id.into());
        self
    }

    /// Adds a structured attribute to the automatic `.started` bookend event.
    #[must_use]
    pub fn with_attr(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.attributes.insert(key.into(), value.into());
        self
    }

    /// Starts the trace/span, automatically logging `<name>.started` at `now_ms`.
    pub fn start(self, now_ms: u64) -> Result<AuditTrace<'a>, ScoreError> {
        if self.name.trim().is_empty() {
            return Err(ScoreError::Config(
                "trace or span name must not be empty".to_owned(),
            ));
        }
        let context = match self.mode {
            ContextMode::NewRoot => TraceContext::new_root()?,
            ContextMode::AttachTrace(trace_id) => TraceContext::for_trace(trace_id)?,
            ContextMode::ChildOf(parent) => parent.child()?,
        };

        let mut start_event = AuditEvent::new(self.severity, format!("{}.started", self.name))
            .with_trace_context(context);
        if let Some(u) = self.actor_user {
            start_event = start_event.with_actor_user(u);
        }
        if let Some(d) = self.actor_device {
            start_event = start_event.with_actor_device(d);
        }
        if let (Some(kind), Some(id)) = (&self.target_kind, &self.target_id) {
            start_event = start_event.with_target(kind.clone(), id.clone());
        }
        for (k, v) in self.attributes {
            start_event = start_event.with_attr(k, v);
        }

        self.logger.log(&start_event, now_ms)?;

        Ok(AuditTrace {
            logger: self.logger,
            name: self.name,
            context,
            severity: self.severity,
            actor_user: self.actor_user,
            actor_device: self.actor_device,
            target_kind: self.target_kind,
            target_id: self.target_id,
            started_at_ms: now_ms,
        })
    }
}

/// Active handle for a correlated audit trace or nested child span.
///
/// Every event logged through this handle automatically carries its [`TraceContext`]
/// (`trace_id`, `span_id`, and optional `parent_span_id`). Close the trace/span with
/// [`AuditTrace::finish`], [`AuditTrace::fail`], or [`AuditTrace::fail_critical`] to emit the
/// matching `<name>.completed` or `<name>.failed` terminal bookend event.
pub struct AuditTrace<'a> {
    logger: &'a ScoreLogger,
    name: String,
    context: TraceContext,
    severity: AuditSeverity,
    actor_user: Option<UserId>,
    actor_device: Option<DeviceId>,
    target_kind: Option<String>,
    target_id: Option<String>,
    started_at_ms: u64,
}

impl<'a> AuditTrace<'a> {
    /// Returns the [`TraceContext`] for this trace or span (suitable for passing across threads,
    /// tasks, or network boundaries).
    pub const fn context(&self) -> TraceContext {
        self.context
    }

    /// Returns the shared [`TraceId`].
    pub const fn trace_id(&self) -> TraceId {
        self.context.trace_id
    }

    /// Returns this span's [`SpanId`].
    pub const fn span_id(&self) -> SpanId {
        self.context.span_id
    }

    /// Returns the parent [`SpanId`] if this is a nested child span (`None` for a root trace).
    pub const fn parent_span_id(&self) -> Option<SpanId> {
        self.context.parent_span_id
    }

    /// Returns the trace/span base name (e.g., `"vault.rotate_key"`).
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns the Unix millisecond timestamp when this trace/span started.
    pub const fn started_at_ms(&self) -> u64 {
        self.started_at_ms
    }

    /// Starts a fluent nested child span builder under this trace/span.
    #[must_use]
    pub fn span(&self, name: impl Into<String>) -> AuditTraceBuilder<'a> {
        AuditTraceBuilder::child_of(
            self.logger,
            self.context,
            name,
            self.actor_user,
            self.actor_device,
        )
    }

    /// Shorthand that immediately starts a nested child span and emits `<name>.started`.
    pub fn start_span(
        &self,
        name: impl Into<String>,
        now_ms: u64,
    ) -> Result<AuditTrace<'a>, ScoreError> {
        self.span(name).start(now_ms)
    }

    fn enrich_event(&self, event: &AuditEvent) -> AuditEvent {
        let mut enriched = event.clone().with_trace_context(self.context);
        if enriched.actor_user.is_none() {
            enriched.actor_user = self.actor_user;
        }
        if enriched.actor_device.is_none() {
            enriched.actor_device = self.actor_device;
        }
        enriched
    }

    /// Logs an [`AuditEvent`] stamped with this trace/span context.
    pub fn log(
        &self,
        event: &AuditEvent,
        now_ms: u64,
    ) -> Result<Option<SignedAuditEntry>, ScoreError> {
        let enriched = self.enrich_event(event);
        self.logger.log(&enriched, now_ms)
    }

    /// Logs an [`AuditEvent`] stamped with this trace/span context and signed by `actor_signer`.
    pub fn log_signed_by(
        &self,
        event: &AuditEvent,
        actor_signer: &SigningKeyPair,
        now_ms: u64,
    ) -> Result<Option<SignedAuditEntry>, ScoreError> {
        let enriched = self.enrich_event(event);
        self.logger.log_signed_by(&enriched, actor_signer, now_ms)
    }

    /// Shorthand logging a `Debug`-level event within this trace/span.
    pub fn debug(
        &self,
        action: impl Into<String>,
        now_ms: u64,
    ) -> Result<Option<SignedAuditEntry>, ScoreError> {
        self.log(&AuditEvent::new(AuditSeverity::Debug, action), now_ms)
    }

    /// Shorthand logging an `Info`-level event within this trace/span.
    pub fn info(
        &self,
        action: impl Into<String>,
        now_ms: u64,
    ) -> Result<Option<SignedAuditEntry>, ScoreError> {
        self.log(&AuditEvent::new(AuditSeverity::Info, action), now_ms)
    }

    /// Shorthand logging a `Notice`-level event within this trace/span.
    pub fn notice(
        &self,
        action: impl Into<String>,
        now_ms: u64,
    ) -> Result<Option<SignedAuditEntry>, ScoreError> {
        self.log(&AuditEvent::new(AuditSeverity::Notice, action), now_ms)
    }

    /// Shorthand logging a `Warning`-level event within this trace/span.
    pub fn warn(
        &self,
        action: impl Into<String>,
        now_ms: u64,
    ) -> Result<Option<SignedAuditEntry>, ScoreError> {
        self.log(&AuditEvent::new(AuditSeverity::Warning, action), now_ms)
    }

    /// Shorthand logging a `Critical`-level event within this trace/span.
    pub fn critical(
        &self,
        action: impl Into<String>,
        now_ms: u64,
    ) -> Result<Option<SignedAuditEntry>, ScoreError> {
        self.log(&AuditEvent::new(AuditSeverity::Critical, action), now_ms)
    }

    fn build_terminal_event(
        &self,
        severity: AuditSeverity,
        suffix: &str,
        now_ms: u64,
    ) -> AuditEvent {
        let duration_ms = now_ms.saturating_sub(self.started_at_ms);
        let mut ev = AuditEvent::new(severity, format!("{}.{suffix}", self.name))
            .with_trace_context(self.context)
            .with_attr("duration_ms", duration_ms.to_string());
        if let Some(u) = self.actor_user {
            ev = ev.with_actor_user(u);
        }
        if let Some(d) = self.actor_device {
            ev = ev.with_actor_device(d);
        }
        if let (Some(kind), Some(id)) = (&self.target_kind, &self.target_id) {
            ev = ev.with_target(kind.clone(), id.clone());
        }
        ev
    }

    /// Closes this trace/span successfully, emitting `<name>.completed` with `duration_ms`.
    pub fn finish(self, now_ms: u64) -> Result<Option<SignedAuditEntry>, ScoreError> {
        let ev = self.build_terminal_event(self.severity, "completed", now_ms);
        self.logger.log(&ev, now_ms)
    }

    /// Closes this trace/span as failed (`Warning` severity), emitting `<name>.failed` with
    /// `error` and `duration_ms` attributes.
    pub fn fail(
        self,
        reason: impl Into<String>,
        now_ms: u64,
    ) -> Result<Option<SignedAuditEntry>, ScoreError> {
        let ev = self
            .build_terminal_event(AuditSeverity::Warning, "failed", now_ms)
            .with_attr("error", reason);
        self.logger.log(&ev, now_ms)
    }

    /// Closes this trace/span as failed (`Critical` severity), emitting `<name>.failed` with
    /// `error` and `duration_ms` attributes.
    pub fn fail_critical(
        self,
        reason: impl Into<String>,
        now_ms: u64,
    ) -> Result<Option<SignedAuditEntry>, ScoreError> {
        let ev = self
            .build_terminal_event(AuditSeverity::Critical, "failed", now_ms)
            .with_attr("error", reason);
        self.logger.log(&ev, now_ms)
    }
}

/// Lifecycle status of a correlated trace derived from its root span's bookend events.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TraceStatus {
    /// No terminal `.completed` or `.failed` bookend has been recorded for the root span yet.
    InProgress,
    /// The root span emitted a `.completed` bookend event.
    Completed,
    /// The root span emitted a `.failed` bookend event.
    Failed,
}

/// High-level operator summary of a correlated trace returned by [`summarize_trace`] or
/// [`crate::AuditQuery::trace_summary`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceSummary {
    /// Shared trace identifier.
    pub trace_id: TraceId,
    /// Root span identifier (`parent_span_id == None`), if present in the queried records.
    pub root_span_id: Option<SpanId>,
    /// Base action name of the root span (with `.started`/`.completed`/`.failed` stripped).
    pub root_action: Option<String>,
    /// Earliest timestamp observed in the trace (Unix ms).
    pub started_at_ms: u64,
    /// Timestamp of the root span's terminal bookend (Unix ms), or `None` if still in progress.
    pub ended_at_ms: Option<u64>,
    /// Elapsed duration (`ended_at_ms - started_at_ms`), or `None` if still in progress.
    pub duration_ms: Option<u64>,
    /// Total number of audit entries in this trace.
    pub event_count: usize,
    /// Number of distinct [`SpanId`]s observed in this trace.
    pub span_count: usize,
    /// Current lifecycle status of the trace.
    pub status: TraceStatus,
    /// Error message from the root `.failed` event, if any.
    pub failure_reason: Option<String>,
}

fn strip_bookend_suffix(action: &str) -> &str {
    action
        .strip_suffix(".started")
        .or_else(|| action.strip_suffix(".completed"))
        .or_else(|| action.strip_suffix(".failed"))
        .unwrap_or(action)
}

/// Computes a [`TraceSummary`] from a slice of decrypted [`AuditRecord`]s belonging to one trace.
///
/// Returns `None` if `records` is empty or contains no decoded events with a `trace_id`.
pub fn summarize_trace(records: &[AuditRecord]) -> Option<TraceSummary> {
    let mut trace_id: Option<TraceId> = None;
    let mut root_span_id: Option<SpanId> = None;
    let mut root_action: Option<String> = None;
    let mut started_at_ms = u64::MAX;
    let mut ended_at_ms: Option<u64> = None;
    let mut status = TraceStatus::InProgress;
    let mut failure_reason: Option<String> = None;
    let mut spans: BTreeSet<SpanId> = BTreeSet::new();
    let mut event_count = 0usize;

    for rec in records {
        let Some(ref ev) = rec.event else {
            continue;
        };
        let Some(tid) = ev.trace_id else {
            continue;
        };
        if trace_id.is_none() {
            trace_id = Some(tid);
        }
        event_count += 1;
        started_at_ms = started_at_ms.min(rec.entry.timestamp_ms);
        if let Some(sid) = ev.span_id {
            spans.insert(sid);
        }

        let is_root = ev.parent_span_id.is_none();
        if is_root {
            if root_span_id.is_none() {
                root_span_id = ev.span_id;
            }
            if root_action.is_none() {
                root_action = Some(strip_bookend_suffix(&ev.action).to_owned());
            }
            if ev.action.ends_with(".completed") {
                status = TraceStatus::Completed;
                ended_at_ms = Some(rec.entry.timestamp_ms);
            } else if ev.action.ends_with(".failed") {
                status = TraceStatus::Failed;
                ended_at_ms = Some(rec.entry.timestamp_ms);
                failure_reason = ev.attributes.get("error").cloned();
            }
        }
    }

    let trace_id = trace_id?;
    let duration_ms = ended_at_ms.map(|end| end.saturating_sub(started_at_ms));
    Some(TraceSummary {
        trace_id,
        root_span_id,
        root_action,
        started_at_ms,
        ended_at_ms,
        duration_ms,
        event_count,
        span_count: spans.len(),
        status,
        failure_reason,
    })
}
