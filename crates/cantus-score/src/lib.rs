//! `cantus-score` — Strictly optional, Serilog-style tamper-evident cryptographic audit log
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

#[cfg(not(target_arch = "wasm32"))]
pub use async_sink::{AsyncAuditSink, BackpressurePolicy};
pub use domain::{
    AuditBundle, AuditChainTip, AuditCheckpoint, AuditEvent, AuditPayloadMode, AuditSeverity,
    PrunedRangeSummary, SignedAuditEntry, verify_audit_chain, verify_no_rollback,
};
pub use error::ScoreError;
pub use logger::{ScoreLogger, ScoreLoggerBuilder};
pub use query::{AuditQuery, AuditRecord};
pub use registry::ScoreRegistry;
pub use retention::{RetentionPolicy, RetentionPolicyBuilder, RetentionReport, execute_retention};
#[cfg(not(target_arch = "wasm32"))]
pub use sinks::FileColdBundleStore;
#[cfg(feature = "sqlite")]
pub use sinks::sqlite::{MIGRATIONS as SCORE_MIGRATIONS, SharedSqliteConnection, SqliteAuditSink};
pub use sinks::{
    AuditSink, ColdBundleStore, ConsoleAuditSink, HotAuditStore, MemoryAuditSink,
    MemoryColdBundleStore,
};
