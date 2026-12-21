//! `cantus-score` — Strictly optional tamper-evident cryptographic audit log
//! with pluggable sinks, encrypted-by-default (`Fermata`) or explicit opt-in plaintext modes,
//! offline chain & rollback verification, and tiered cold-bundle retention.

#[cfg(not(target_arch = "wasm32"))]
pub mod async_sink;
pub mod domain;
pub mod error;
pub mod logger;
pub mod query;
pub mod registry;
pub mod retention;
pub mod sinks;
pub mod trace;

#[cfg(not(target_arch = "wasm32"))]
pub use async_sink::{AsyncAuditSink, BackpressurePolicy};
pub use cantus_tonic::{SpanId, TraceId};
pub use domain::{
    AuditBundle, AuditChainTip, AuditCheckpoint, AuditEvent, AuditPayloadMode, AuditSeverity,
    ChainAnchor, PrunedRangeSummary, SignedAuditEntry, SpanBookend, verify_audit_chain,
    verify_bundle_continuity, verify_no_rollback,
};
pub use error::ScoreError;
pub use logger::{ScoreLogger, ScoreLoggerBuilder};
pub use query::{AuditQuery, AuditQueryResult, AuditRecord, DEFAULT_MAX_SCANNED_ENTRIES};
pub use registry::ScoreRegistry;
pub use retention::{
    RetentionPolicy, RetentionPolicyBuilder, RetentionReport, VerifiedBundles, execute_retention,
    execute_retention_with_keys, load_verified_bundles,
};
#[cfg(not(target_arch = "wasm32"))]
pub use sinks::FileColdBundleStore;
#[cfg(feature = "sqlite")]
pub use sinks::sqlite::{MIGRATIONS as SCORE_MIGRATIONS, SharedSqliteConnection, SqliteAuditSink};
pub use sinks::{
    AuditSink, ColdBundleStore, ConsoleAuditSink, HotAuditStore, MemoryAuditSink,
    MemoryColdBundleStore,
};
pub use trace::{
    AuditTrace, AuditTraceBuilder, MAX_TRACE_ATTR_KEY_BYTES, MAX_TRACE_ATTR_VALUE_BYTES,
    MAX_TRACE_ATTRS_PER_EVENT, MAX_TRACE_FAILURE_CODE_BYTES, MAX_TRACE_FAILURE_REASON_BYTES,
    MAX_TRACE_NAME_BYTES, MAX_TRACE_TARGET_BYTES, TraceContext, TraceStatus, TraceSummary,
    generate_span_id, generate_trace_id, root_span_id, summarize_trace,
};
