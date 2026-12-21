//! Correlated traces and nested spans for `cantus-score`.
//!
//! A trace correlates a sequence of audit events across a single logical job, session, or
//! multi-step operation via a shared [`TraceId`], while nested child spans link sub-tasks
//! via [`SpanId`] and `parent_span_id`.
//!
//! All trace and span identifiers are stored **inside** [`AuditEvent`] so that in default
//! `EncryptedFermata` mode untrusted storage and relays cannot correlate which entries belong
//! to the same operation.

use core::fmt;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering};

use cantus_fermata::{SigningKeyPair, blake3_hash, random_array};
use cantus_tonic::{DeviceId, SpanId, TraceId, UserId};

use crate::domain::{AuditEvent, AuditSeverity, SignedAuditEntry, SpanBookend};
use crate::error::ScoreError;
use crate::logger::ScoreLogger;
use crate::query::AuditRecord;

/// Maximum byte length of a trace or span name, and of the action of any event carrying a
/// trace id (span bookends may exceed it only by their `.started`-style suffix).
pub const MAX_TRACE_NAME_BYTES: usize = 128;
/// Maximum byte length of an attribute key on an event carrying a trace id.
pub const MAX_TRACE_ATTR_KEY_BYTES: usize = 64;
/// Maximum byte length of an attribute value on an event carrying a trace id; longer values are
/// truncated and end with `...[truncated]`.
pub const MAX_TRACE_ATTR_VALUE_BYTES: usize = 1_024;
/// Maximum number of attributes on an event carrying a trace id.
pub const MAX_TRACE_ATTRS_PER_EVENT: usize = 32;
/// Maximum byte length of a failure reason; longer reasons are truncated and end with
/// `...[truncated]`.
pub const MAX_TRACE_FAILURE_REASON_BYTES: usize = 512;
/// Maximum byte length of a failure code passed to [`AuditTrace::fail_with_code`].
pub const MAX_TRACE_FAILURE_CODE_BYTES: usize = 64;
/// Maximum byte length of the target kind and of the target id on an event carrying a trace id.
pub const MAX_TRACE_TARGET_BYTES: usize = 256;

const TRUNCATION_MARKER: &str = "...[truncated]";
const ROOT_SPAN_DOMAIN: &[u8] = b"cantus.score.v1.root-span\0";
const CONTEXT_VERSION: u8 = 1;

fn truncate_with_marker(value: &str, max_bytes: usize) -> String {
    if value.len() <= max_bytes {
        return value.to_owned();
    }
    let mut cut = max_bytes.saturating_sub(TRUNCATION_MARKER.len());
    while !value.is_char_boundary(cut) {
        cut -= 1;
    }
    format!("{}{TRUNCATION_MARKER}", &value[..cut])
}

/// Applies the trace size limits to an event carrying a trace id: an over-long action, target
/// kind, target id or attribute key, or too many attributes, is rejected; over-long attribute
/// values are truncated.
pub(crate) fn bound_trace_event(event: &AuditEvent) -> Result<AuditEvent, ScoreError> {
    let max_action = MAX_TRACE_NAME_BYTES
        + event
            .bookend()
            .map_or(0, |bookend| bookend.suffix().len() + 1);
    if event.action.len() > max_action {
        return Err(ScoreError::Config(format!(
            "traced event action exceeds {MAX_TRACE_NAME_BYTES} bytes"
        )));
    }
    if [&event.target_kind, &event.target_id]
        .into_iter()
        .flatten()
        .any(|t| t.len() > MAX_TRACE_TARGET_BYTES)
    {
        return Err(ScoreError::Config(format!(
            "traced event target exceeds {MAX_TRACE_TARGET_BYTES} bytes"
        )));
    }
    if event.attributes.len() > MAX_TRACE_ATTRS_PER_EVENT {
        return Err(ScoreError::Config(format!(
            "traced event carries more than {MAX_TRACE_ATTRS_PER_EVENT} attributes"
        )));
    }
    if event
        .attributes
        .keys()
        .any(|k| k.len() > MAX_TRACE_ATTR_KEY_BYTES)
    {
        return Err(ScoreError::Config(format!(
            "traced event attribute key exceeds {MAX_TRACE_ATTR_KEY_BYTES} bytes"
        )));
    }
    let mut bounded = event.clone();
    for value in bounded.attributes.values_mut() {
        if value.len() > MAX_TRACE_ATTR_VALUE_BYTES {
            *value = truncate_with_marker(value, MAX_TRACE_ATTR_VALUE_BYTES);
        }
    }
    Ok(bounded)
}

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

/// Returns the [`SpanId`] of the root span of `trace_id`.
///
/// The root span id is derived from the trace id, so every participant that knows the trace id
/// agrees on which span is the root without the id having to be passed along separately.
#[must_use]
pub fn root_span_id(trace_id: TraceId) -> SpanId {
    let mut input = Vec::with_capacity(ROOT_SPAN_DOMAIN.len() + 16);
    input.extend_from_slice(ROOT_SPAN_DOMAIN);
    input.extend_from_slice(trace_id.as_bytes());
    let digest = blake3_hash(&input);
    let mut id = [0u8; 16];
    id.copy_from_slice(&digest[..16]);
    if id == [0u8; 16] {
        id[15] = 1;
    }
    SpanId::from_bytes(id)
}

/// Copyable correlation context linking an event to a trace and span hierarchy, with a fixed
/// binary encoding ([`TraceContext::to_bytes`]) for crossing process or FFI boundaries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TraceContext {
    /// Shared trace identifier grouping the entire logical operation.
    pub trace_id: TraceId,
    /// Identifier of the current span within `trace_id`.
    pub span_id: SpanId,
    /// Parent span identifier when this span is nested inside another span (`None` for root).
    pub parent_span_id: Option<SpanId>,
    /// Acting user inherited by spans and events attached under this context.
    pub actor_user: Option<UserId>,
    /// Acting device inherited by spans and events attached under this context.
    pub actor_device: Option<DeviceId>,
}

impl TraceContext {
    /// Length in bytes of the fixed encoding produced by [`Self::to_bytes`].
    pub const ENCODED_LEN: usize = 84;

    /// Generates the root [`TraceContext`] of a new trace with a fresh CSPRNG [`TraceId`].
    pub fn new_root() -> Result<Self, ScoreError> {
        Ok(Self::root_of(generate_trace_id()?))
    }

    fn nil_checked(self) -> Result<Self, ScoreError> {
        if self.trace_id.is_nil()
            || self.span_id.is_nil()
            || self.parent_span_id.is_some_and(|p| p.is_nil())
        {
            return Err(ScoreError::Config(
                "trace context must not contain nil identifiers".to_owned(),
            ));
        }
        Ok(self)
    }

    fn root_of(trace_id: TraceId) -> Self {
        Self {
            trace_id,
            span_id: root_span_id(trace_id),
            parent_span_id: None,
            actor_user: None,
            actor_device: None,
        }
    }

    /// Creates a new span attached to an existing [`TraceId`] as a direct child of that trace's
    /// root span.
    pub fn for_trace(trace_id: TraceId) -> Result<Self, ScoreError> {
        if trace_id.is_nil() {
            return Err(ScoreError::Config("trace_id must not be nil".to_owned()));
        }
        Self::root_of(trace_id).child()
    }

    /// Returns the [`SpanId`] of this trace's root span.
    #[must_use]
    pub fn root_span_id(&self) -> SpanId {
        root_span_id(self.trace_id)
    }

    /// Derives a nested child [`TraceContext`] whose `parent_span_id` is `Some(self.span_id)`,
    /// inheriting the acting user and device.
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
            actor_user: self.actor_user,
            actor_device: self.actor_device,
        })
    }

    /// Encodes this context into its fixed [`Self::ENCODED_LEN`]-byte form: a version byte,
    /// `trace_id`, `span_id`, then a presence byte and 16 bytes each for `parent_span_id`,
    /// `actor_user`, and `actor_device`. Fails if any identifier is nil.
    pub fn to_bytes(&self) -> Result<[u8; Self::ENCODED_LEN], ScoreError> {
        self.nil_checked()?;
        let mut out = [0u8; Self::ENCODED_LEN];
        out[0] = CONTEXT_VERSION;
        out[1..17].copy_from_slice(self.trace_id.as_bytes());
        out[17..33].copy_from_slice(self.span_id.as_bytes());
        let optional = [
            self.parent_span_id.map(|p| *p.as_bytes()),
            self.actor_user.map(|u| *u.as_bytes()),
            self.actor_device.map(|d| *d.as_bytes()),
        ];
        for (slot, id) in out[33..].as_chunks_mut::<17>().0.iter_mut().zip(optional) {
            if let Some(bytes) = id {
                slot[0] = 1;
                slot[1..].copy_from_slice(&bytes);
            }
        }
        Ok(out)
    }

    /// Decodes a context produced by [`Self::to_bytes`], rejecting a wrong length or version,
    /// nil identifiers, and non-canonical optional fields.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ScoreError> {
        let bytes: &[u8; Self::ENCODED_LEN] =
            bytes.try_into().map_err(|_| ScoreError::InvalidEncoding)?;
        if bytes[0] != CONTEXT_VERSION {
            return Err(ScoreError::InvalidEncoding);
        }
        let id_at = |start: usize| -> Result<[u8; 16], ScoreError> {
            bytes[start..start + 16]
                .try_into()
                .map_err(|_| ScoreError::InvalidEncoding)
        };
        let optional_at = |start: usize| -> Result<Option<[u8; 16]>, ScoreError> {
            let id = id_at(start + 1)?;
            match bytes[start] {
                0 if id == [0u8; 16] => Ok(None),
                1 => Ok(Some(id)),
                _ => Err(ScoreError::InvalidEncoding),
            }
        };
        Self {
            trace_id: TraceId::from_bytes(id_at(1)?),
            span_id: SpanId::from_bytes(id_at(17)?),
            parent_span_id: optional_at(33)?.map(SpanId::from_bytes),
            actor_user: optional_at(50)?.map(UserId::from_bytes),
            actor_device: optional_at(67)?.map(DeviceId::from_bytes),
        }
        .nil_checked()
        .map_err(|_| ScoreError::InvalidEncoding)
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
#[must_use = "a trace builder records nothing until `start` is called"]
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
    fn new(logger: &'a ScoreLogger, name: impl Into<String>, mode: ContextMode) -> Self {
        let (actor_user, actor_device) = match &mode {
            ContextMode::ChildOf(parent) => (parent.actor_user, parent.actor_device),
            ContextMode::NewRoot | ContextMode::AttachTrace(_) => (None, None),
        };
        Self {
            logger,
            name: name.into(),
            mode,
            severity: AuditSeverity::Info,
            actor_user,
            actor_device,
            target_kind: None,
            target_id: None,
            attributes: BTreeMap::new(),
        }
    }

    pub(crate) fn new_root(logger: &'a ScoreLogger, name: impl Into<String>) -> Self {
        Self::new(logger, name, ContextMode::NewRoot)
    }

    pub(crate) fn attach_trace(
        logger: &'a ScoreLogger,
        trace_id: TraceId,
        name: impl Into<String>,
    ) -> Self {
        Self::new(logger, name, ContextMode::AttachTrace(trace_id))
    }

    pub(crate) fn child_of(
        logger: &'a ScoreLogger,
        parent: TraceContext,
        name: impl Into<String>,
    ) -> Self {
        Self::new(logger, name, ContextMode::ChildOf(parent))
    }

    /// Sets the [`AuditSeverity`] used for the automatic `.started` and `.completed` bookends.
    ///
    /// The severity also decides, once, whether the span is recorded at all: see
    /// [`Self::start`].
    pub const fn with_severity(mut self, severity: AuditSeverity) -> Self {
        self.severity = severity;
        self
    }

    /// Sets the default acting [`UserId`] stamped onto bookends and child events.
    pub const fn with_actor_user(mut self, user_id: UserId) -> Self {
        self.actor_user = Some(user_id);
        self
    }

    /// Sets the default acting [`DeviceId`] stamped onto bookends and child events.
    pub const fn with_actor_device(mut self, device_id: DeviceId) -> Self {
        self.actor_device = Some(device_id);
        self
    }

    /// Sets the target resource kind and identifier stamped onto the bookend events.
    ///
    /// A kind or id longer than [`MAX_TRACE_TARGET_BYTES`] makes [`Self::start`] fail.
    pub fn with_target(mut self, kind: impl Into<String>, id: impl Into<String>) -> Self {
        self.target_kind = Some(kind.into());
        self.target_id = Some(id.into());
        self
    }

    /// Adds a structured attribute to the automatic `.started` bookend event.
    ///
    /// Keys longer than [`MAX_TRACE_ATTR_KEY_BYTES`] or more than [`MAX_TRACE_ATTRS_PER_EVENT`]
    /// attributes make [`Self::start`] fail; values longer than [`MAX_TRACE_ATTR_VALUE_BYTES`]
    /// are truncated.
    pub fn with_attr(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.attributes.insert(key.into(), value.into());
        self
    }

    /// Starts the trace/span, automatically logging `<name>.started` at `now_ms`.
    ///
    /// Whether the span is recorded is decided here, once, by comparing its severity with the
    /// logger's minimum severity:
    ///
    /// - A **recorded** span always writes both of its bookends, whatever their own severity.
    /// - A **suppressed** span writes no bookends at all (not on start, finish, failure, or
    ///   drop). Its handle stays usable and is transparent: events logged through it, and child
    ///   spans started from it, attach to the nearest recorded ancestor span and are filtered by
    ///   their own severity as usual.
    ///
    /// Fails if `name` is empty or longer than [`MAX_TRACE_NAME_BYTES`].
    pub fn start(self, now_ms: u64) -> Result<AuditTrace<'a>, ScoreError> {
        if self.name.trim().is_empty() {
            return Err(ScoreError::Config(
                "trace or span name must not be empty".to_owned(),
            ));
        }
        if self.name.len() > MAX_TRACE_NAME_BYTES {
            return Err(ScoreError::Config(format!(
                "trace or span name exceeds {MAX_TRACE_NAME_BYTES} bytes"
            )));
        }
        let recorded = self.severity >= self.logger.minimum_severity();
        let mut context = match self.mode {
            ContextMode::NewRoot => TraceContext::new_root()?,
            ContextMode::AttachTrace(trace_id) if recorded => TraceContext::for_trace(trace_id)?,
            ContextMode::AttachTrace(trace_id) => TraceContext::root_of(trace_id).nil_checked()?,
            ContextMode::ChildOf(parent) if recorded => parent.child()?,
            ContextMode::ChildOf(parent) => parent.nil_checked()?,
        };
        context.actor_user = self.actor_user;
        context.actor_device = self.actor_device;

        let mut trace = AuditTrace {
            logger: self.logger,
            name: self.name,
            context,
            severity: self.severity,
            target_kind: self.target_kind,
            target_id: self.target_id,
            started_at_ms: now_ms,
            last_seen_ms: AtomicU64::new(now_ms),
            recorded,
            closed: !recorded,
        };
        if recorded {
            let mut start_event =
                trace.build_bookend_event(self.severity, SpanBookend::Started, now_ms);
            for (k, v) in self.attributes {
                start_event = start_event.with_attr(k, v);
            }
            if let Err(err) = self.logger.write_bookend(&start_event, now_ms) {
                // Without a recorded start there is no span to mark as abandoned.
                trace.closed = !matches!(err, ScoreError::PartialWrite { .. });
                return Err(err);
            }
        }
        Ok(trace)
    }
}

/// Active handle for a correlated audit trace or nested child span.
///
/// Every event logged through this handle automatically carries its [`TraceContext`]
/// (`trace_id`, `span_id`, and optional `parent_span_id`). Close the trace/span with
/// [`AuditTrace::finish`], [`AuditTrace::fail`], [`AuditTrace::fail_with_code`], or
/// [`AuditTrace::fail_critical`] to emit the matching `<name>.completed` or `<name>.failed`
/// terminal bookend event.
///
/// Dropping a recorded handle that was never closed (an early `?` return, a panic) writes a
/// best-effort `<name>.abandoned` bookend, timestamped with the latest time this handle saw, so
/// the trace does not stay in progress forever. Errors while writing it are ignored.
#[must_use = "dropping a trace handle without finishing it records the span as abandoned"]
pub struct AuditTrace<'a> {
    logger: &'a ScoreLogger,
    name: String,
    context: TraceContext,
    severity: AuditSeverity,
    target_kind: Option<String>,
    target_id: Option<String>,
    started_at_ms: u64,
    last_seen_ms: AtomicU64,
    recorded: bool,
    closed: bool,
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

    /// Returns `false` when this span was suppressed by the logger's minimum severity at start
    /// (see [`AuditTraceBuilder::start`]); such a span writes no bookends.
    pub const fn is_recorded(&self) -> bool {
        self.recorded
    }

    /// Starts a fluent nested child span builder under this trace/span.
    pub fn span(&self, name: impl Into<String>) -> AuditTraceBuilder<'a> {
        AuditTraceBuilder::child_of(self.logger, self.context, name)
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
        enriched.bookend = None;
        if enriched.actor_user.is_none() {
            enriched.actor_user = self.context.actor_user;
        }
        if enriched.actor_device.is_none() {
            enriched.actor_device = self.context.actor_device;
        }
        enriched
    }

    /// Logs an [`AuditEvent`] stamped with this trace/span context.
    ///
    /// The event must respect the trace size limits ([`MAX_TRACE_NAME_BYTES`] for its action,
    /// [`MAX_TRACE_TARGET_BYTES`], [`MAX_TRACE_ATTRS_PER_EVENT`], [`MAX_TRACE_ATTR_KEY_BYTES`]);
    /// attribute values longer than [`MAX_TRACE_ATTR_VALUE_BYTES`] are truncated.
    pub fn log(
        &self,
        event: &AuditEvent,
        now_ms: u64,
    ) -> Result<Option<SignedAuditEntry>, ScoreError> {
        self.last_seen_ms.fetch_max(now_ms, Ordering::Relaxed);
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
        self.last_seen_ms.fetch_max(now_ms, Ordering::Relaxed);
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

    fn build_bookend_event(
        &self,
        severity: AuditSeverity,
        bookend: SpanBookend,
        now_ms: u64,
    ) -> AuditEvent {
        let mut ev = AuditEvent::new(severity, format!("{}.{}", self.name, bookend.suffix()))
            .with_trace_context(self.context)
            .with_bookend(bookend);
        if bookend != SpanBookend::Started {
            let duration_ms = now_ms.saturating_sub(self.started_at_ms);
            ev = ev.with_attr("duration_ms", duration_ms.to_string());
        }
        if let Some(u) = self.context.actor_user {
            ev = ev.with_actor_user(u);
        }
        if let Some(d) = self.context.actor_device {
            ev = ev.with_actor_device(d);
        }
        if let (Some(kind), Some(id)) = (&self.target_kind, &self.target_id) {
            ev = ev.with_target(kind.clone(), id.clone());
        }
        ev
    }

    /// Writes the terminal bookend unless the span is already closed (or was suppressed).
    ///
    /// The span stays open after a failed write so the caller can retry, except after a partial
    /// write, where at least one sink already holds the bookend.
    fn close(
        &mut self,
        severity: AuditSeverity,
        bookend: SpanBookend,
        attr: Option<(&str, String)>,
        now_ms: u64,
    ) -> Result<Option<SignedAuditEntry>, ScoreError> {
        if self.closed {
            return Ok(None);
        }
        let mut ev = self.build_bookend_event(severity, bookend, now_ms);
        if let Some((key, value)) = attr {
            ev = ev.with_attr(key, value);
        }
        match self.logger.write_bookend(&ev, now_ms) {
            Ok(entry) => {
                self.closed = true;
                Ok(Some(entry))
            }
            Err(err) => {
                self.closed = matches!(err, ScoreError::PartialWrite { .. });
                Err(err)
            }
        }
    }

    /// Closes this trace/span successfully, emitting `<name>.completed` with `duration_ms`.
    ///
    /// Returns `Ok(None)` for a suppressed span. If the bookend cannot be written the handle is
    /// consumed anyway and its drop records `<name>.abandoned` on a best-effort basis; use
    /// [`Self::try_finish`] to keep the handle and retry instead.
    pub fn finish(mut self, now_ms: u64) -> Result<Option<SignedAuditEntry>, ScoreError> {
        self.try_finish(now_ms)
    }

    /// Like [`Self::finish`], but borrows the handle so a failed write can be retried. Once it
    /// succeeds the span is closed and further closing calls return `Ok(None)`.
    pub fn try_finish(&mut self, now_ms: u64) -> Result<Option<SignedAuditEntry>, ScoreError> {
        self.last_seen_ms.fetch_max(now_ms, Ordering::Relaxed);
        self.close(self.severity, SpanBookend::Completed, None, now_ms)
    }

    /// Closes this trace/span as failed (`Warning` severity), emitting `<name>.failed` with
    /// `error` and `duration_ms` attributes.
    ///
    /// `reason` is stored in the audit log as given (truncated to
    /// [`MAX_TRACE_FAILURE_REASON_BYTES`]). Raw error text often contains paths, identifiers, or
    /// user data, and in plaintext opt-in mode it is readable by anyone with access to the log:
    /// prefer [`Self::fail_with_code`] unless the text is known to be harmless.
    pub fn fail(
        mut self,
        reason: impl Into<String>,
        now_ms: u64,
    ) -> Result<Option<SignedAuditEntry>, ScoreError> {
        self.try_fail(reason, now_ms)
    }

    /// Like [`Self::fail`], but borrows the handle so a failed write can be retried.
    pub fn try_fail(
        &mut self,
        reason: impl Into<String>,
        now_ms: u64,
    ) -> Result<Option<SignedAuditEntry>, ScoreError> {
        self.last_seen_ms.fetch_max(now_ms, Ordering::Relaxed);
        let reason = truncate_with_marker(&reason.into(), MAX_TRACE_FAILURE_REASON_BYTES);
        self.close(
            AuditSeverity::Warning,
            SpanBookend::Failed,
            Some(("error", reason)),
            now_ms,
        )
    }

    /// Closes this trace/span as failed (`Warning` severity), recording only a short,
    /// non-sensitive `error_code` attribute (e.g. `"relay_unreachable"`) instead of error text.
    ///
    /// `code` must be 1 to [`MAX_TRACE_FAILURE_CODE_BYTES`] bytes of ASCII letters, digits, `_`,
    /// `-`, `.` or `:`; anything else is rejected so free-form text cannot slip through.
    pub fn fail_with_code(
        mut self,
        code: &str,
        now_ms: u64,
    ) -> Result<Option<SignedAuditEntry>, ScoreError> {
        self.last_seen_ms.fetch_max(now_ms, Ordering::Relaxed);
        let valid = !code.is_empty()
            && code.len() <= MAX_TRACE_FAILURE_CODE_BYTES
            && code
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':'));
        if !valid {
            return Err(ScoreError::Config(
                "failure code must be a short ASCII identifier".to_owned(),
            ));
        }
        self.close(
            AuditSeverity::Warning,
            SpanBookend::Failed,
            Some(("error_code", code.to_owned())),
            now_ms,
        )
    }

    /// Closes this trace/span as failed (`Critical` severity), emitting `<name>.failed` with
    /// `error` and `duration_ms` attributes. The same caution about `reason` as for
    /// [`Self::fail`] applies.
    pub fn fail_critical(
        mut self,
        reason: impl Into<String>,
        now_ms: u64,
    ) -> Result<Option<SignedAuditEntry>, ScoreError> {
        self.last_seen_ms.fetch_max(now_ms, Ordering::Relaxed);
        let reason = truncate_with_marker(&reason.into(), MAX_TRACE_FAILURE_REASON_BYTES);
        self.close(
            AuditSeverity::Critical,
            SpanBookend::Failed,
            Some(("error", reason)),
            now_ms,
        )
    }
}

impl Drop for AuditTrace<'_> {
    fn drop(&mut self) {
        if !self.closed {
            let now_ms = self.last_seen_ms.load(Ordering::Relaxed);
            let _ = self.close(AuditSeverity::Warning, SpanBookend::Abandoned, None, now_ms);
        }
    }
}

/// Lifecycle status of a correlated trace derived from its root span's bookend events.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TraceStatus {
    /// No terminal bookend has been recorded for the root span yet.
    InProgress,
    /// The root span emitted a `.completed` bookend event.
    Completed,
    /// The root span emitted a `.failed` bookend event.
    Failed,
    /// The root span's handle was dropped without being finished or failed.
    Abandoned,
}

/// High-level operator summary of a correlated trace returned by [`summarize_trace`] or
/// [`crate::AuditQuery::trace_summary`].
///
/// The `Debug` output never prints `failure_reason`, which may hold raw error text.
#[derive(Clone, PartialEq, Eq)]
pub struct TraceSummary {
    /// Shared trace identifier.
    pub trace_id: TraceId,
    /// Root span identifier ([`root_span_id`]), if any event of the root span is among the
    /// queried records.
    pub root_span_id: Option<SpanId>,
    /// Base name of the root span, taken from its bookend events.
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
    /// Error text from the root span's `.failed` bookend, if it failed with a reason.
    pub failure_reason: Option<String>,
    /// Error code from the root span's `.failed` bookend, if it failed with a code.
    pub failure_code: Option<String>,
    /// `true` when the summary may not cover the whole trace: the root span's `.started` bookend
    /// was not among the records (it may have moved to cold storage, see
    /// [`crate::AuditQuery::with_cold_bundles`]), or the query skipped unreadable entries,
    /// rejected cold bundles, or stopped at its scan limit.
    pub possibly_incomplete: bool,
}

impl fmt::Debug for TraceSummary {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TraceSummary")
            .field("trace_id", &self.trace_id)
            .field("root_span_id", &self.root_span_id)
            .field("root_action", &self.root_action)
            .field("started_at_ms", &self.started_at_ms)
            .field("ended_at_ms", &self.ended_at_ms)
            .field("duration_ms", &self.duration_ms)
            .field("event_count", &self.event_count)
            .field("span_count", &self.span_count)
            .field("status", &self.status)
            .field(
                "failure_reason",
                &self.failure_reason.as_ref().map(|_| "<redacted>"),
            )
            .field("failure_code", &self.failure_code)
            .field("possibly_incomplete", &self.possibly_incomplete)
            .finish()
    }
}

/// Computes a [`TraceSummary`] from a slice of decrypted [`AuditRecord`]s belonging to one trace.
///
/// Status is taken only from the marked bookend events ([`AuditEvent::bookend`]) of the root
/// span ([`root_span_id`]); the action name of an ordinary event and the bookends of other spans
/// never affect it. A later successful bookend clears an earlier failure reason.
///
/// Returns `None` if `records` is empty or contains no decoded events with a `trace_id`.
pub fn summarize_trace(records: &[AuditRecord]) -> Option<TraceSummary> {
    let mut trace: Option<(TraceId, SpanId)> = None;
    let mut root_seen = false;
    let mut root_started = false;
    let mut root_action: Option<String> = None;
    let mut started_at_ms = u64::MAX;
    let mut ended_at_ms: Option<u64> = None;
    let mut status = TraceStatus::InProgress;
    let mut failure_reason: Option<String> = None;
    let mut failure_code: Option<String> = None;
    let mut spans: BTreeSet<SpanId> = BTreeSet::new();
    let mut event_count = 0usize;

    for rec in records {
        let Some(ref ev) = rec.event else {
            continue;
        };
        let Some(tid) = ev.trace_id else {
            continue;
        };
        let (trace_id, root_span) = *trace.get_or_insert_with(|| (tid, root_span_id(tid)));
        if tid != trace_id {
            continue;
        }
        event_count += 1;
        started_at_ms = started_at_ms.min(rec.entry.timestamp_ms);
        if let Some(sid) = ev.span_id {
            spans.insert(sid);
        }
        if ev.span_id != Some(root_span) {
            continue;
        }
        root_seen = true;
        let Some(bookend) = ev.bookend() else {
            continue;
        };
        if root_action.is_none() {
            let suffix = format!(".{}", bookend.suffix());
            root_action = Some(
                ev.action
                    .strip_suffix(suffix.as_str())
                    .unwrap_or(&ev.action)
                    .to_owned(),
            );
        }
        if bookend == SpanBookend::Started {
            root_started = true;
            continue;
        }
        ended_at_ms = Some(rec.entry.timestamp_ms);
        (status, failure_reason, failure_code) = match bookend {
            SpanBookend::Failed => (
                TraceStatus::Failed,
                ev.attributes.get("error").cloned(),
                ev.attributes.get("error_code").cloned(),
            ),
            SpanBookend::Abandoned => (TraceStatus::Abandoned, None, None),
            SpanBookend::Started | SpanBookend::Completed => (TraceStatus::Completed, None, None),
        };
    }

    let (trace_id, root_span) = trace?;
    let duration_ms = ended_at_ms.map(|end| end.saturating_sub(started_at_ms));
    Some(TraceSummary {
        trace_id,
        root_span_id: root_seen.then_some(root_span),
        root_action,
        started_at_ms,
        ended_at_ms,
        duration_ms,
        event_count,
        span_count: spans.len(),
        status,
        failure_reason,
        failure_code,
        possibly_incomplete: !root_started,
    })
}

#[cfg(test)]
mod tests {
    use cantus_tonic::{OctaveId, OpusId};

    use super::*;

    fn record(seq: u64, event: AuditEvent) -> Result<AuditRecord, ScoreError> {
        let entry = SignedAuditEntry::create(
            seq,
            OpusId::DEFAULT,
            OctaveId::DEFAULT,
            seq * 100,
            [0u8; 32],
            &event,
            None,
            &SigningKeyPair::generate()?,
        )?;
        Ok(AuditRecord {
            entry,
            event: Some(event),
        })
    }

    #[test]
    fn later_successful_root_bookend_clears_failure_reason() -> Result<(), ScoreError> {
        let root = TraceContext::new_root()?;
        let bookend = |kind: SpanBookend| {
            AuditEvent::new(AuditSeverity::Info, format!("job.{}", kind.suffix()))
                .with_trace_context(root)
                .with_bookend(kind)
        };
        let mut records = vec![
            record(1, bookend(SpanBookend::Started))?,
            record(2, bookend(SpanBookend::Failed).with_attr("error", "boom"))?,
        ];
        let failed = summarize_trace(&records).ok_or(ScoreError::InvalidEncoding)?;
        assert_eq!(failed.status, TraceStatus::Failed);
        assert_eq!(failed.failure_reason.as_deref(), Some("boom"));

        records.push(record(3, bookend(SpanBookend::Completed))?);
        let recovered = summarize_trace(&records).ok_or(ScoreError::InvalidEncoding)?;
        assert_eq!(recovered.status, TraceStatus::Completed);
        assert_eq!(recovered.failure_reason, None);
        assert_eq!(recovered.ended_at_ms, Some(300));
        Ok(())
    }
}
