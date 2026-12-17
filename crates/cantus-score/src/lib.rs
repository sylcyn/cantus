//! `cantus-score` — Strictly optional, Serilog-style tamper-evident cryptographic audit log
//! with pluggable sinks, encrypted-by-default (`Fermata`) or explicit opt-in plaintext modes,
//! offline chain & rollback verification, and tiered cold-bundle retention.

pub mod domain;
pub mod error;
pub mod logger;
pub mod retention;
pub mod sinks;

pub use domain::{
    AuditBundle, AuditChainTip, AuditCheckpoint, AuditEvent, AuditPayloadMode, AuditSeverity,
    PrunedRangeSummary, SignedAuditEntry, verify_audit_chain, verify_no_rollback,
};
pub use error::ScoreError;
pub use logger::{ScoreLogger, ScoreLoggerBuilder};
pub use retention::{RetentionPolicy, RetentionPolicyBuilder, RetentionReport, execute_retention};
#[cfg(feature = "sqlite")]
pub use sinks::sqlite::{MIGRATIONS as SCORE_MIGRATIONS, SharedSqliteConnection, SqliteAuditSink};
pub use sinks::{
    AuditSink, ColdBundleStore, ConsoleAuditSink, HotAuditStore, MemoryAuditSink,
    MemoryColdBundleStore,
};
