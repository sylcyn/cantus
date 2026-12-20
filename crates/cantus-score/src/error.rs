//! Structured error types for `cantus-score`.

use core::fmt;

use cantus_fermata::FermataError;
use cantus_tonic::TonicError;

use crate::domain::SignedAuditEntry;

/// Errors returned by `cantus-score` audit logging, verification, sink I/O, and retention compaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScoreError {
    /// Core codec or migration failure.
    Tonic(TonicError),
    /// Cryptographic signing, verification, or `Fermata` sealing/opening failure.
    Fermata(FermataError),
    /// Logger configuration is incomplete or invalid (e.g., no encryption key and no plaintext opt-in).
    Config(String),
    /// Storage or sink I/O failure.
    Storage(String),
    /// Chain integrity check failed (tampered entry, broken `prev_hash`, sequence gap, or bad signature).
    ChainIntegrityViolation(String),
    /// Server or store attempted a rollback / tail-truncation against a client's known checkpoint.
    RollbackDetected {
        /// Sequence number the verifier already observed.
        expected_min_seq: u64,
        /// Actual sequence number presented.
        observed_seq: u64,
    },
    /// At least one sink accepted `entry` (so the hash-chain tip advanced to `entry.seq`),
    /// while one or more sibling sinks failed. Callers should backfill failed sink(s) with
    /// `entry` directly instead of calling `ScoreLogger::log` again (which would allocate `seq + 1`).
    PartialWrite {
        /// Signed audit entry already persisted by `succeeded_sinks` sink(s).
        entry: Box<SignedAuditEntry>,
        /// Number of sinks that persisted `entry`.
        succeeded_sinks: usize,
        /// Number of sinks that returned an error.
        failed_sinks: usize,
        /// 0-based indices (matching registration order on `ScoreLoggerBuilder`) of sinks that
        /// failed so callers can target backfill strictly to the failed sink(s).
        failed_sink_indices: Vec<usize>,
        /// First sink error encountered.
        cause: Box<ScoreError>,
    },
    /// Invalid or unsupported wire payload.
    InvalidEncoding,
}

impl fmt::Display for ScoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tonic(e) => write!(f, "tonic error: {e}"),
            Self::Fermata(e) => write!(f, "fermata error: {e}"),
            Self::Config(msg) => write!(f, "audit configuration error: {msg}"),
            Self::Storage(msg) => write!(f, "audit storage error: {msg}"),
            Self::ChainIntegrityViolation(msg) => {
                write!(f, "audit chain integrity violation: {msg}")
            }
            Self::RollbackDetected {
                expected_min_seq,
                observed_seq,
            } => write!(
                f,
                "audit rollback detected: expected seq >= {expected_min_seq}, observed {observed_seq}"
            ),
            Self::PartialWrite {
                entry,
                succeeded_sinks,
                failed_sinks,
                failed_sink_indices,
                cause,
            } => write!(
                f,
                "partial audit fan-out at seq {} ({succeeded_sinks} succeeded, {failed_sinks} failed at sink indices {failed_sink_indices:?}): {cause}",
                entry.seq
            ),
            Self::InvalidEncoding => f.write_str("invalid audit binary encoding"),
        }
    }
}

impl std::error::Error for ScoreError {}

impl From<TonicError> for ScoreError {
    fn from(value: TonicError) -> Self {
        Self::Tonic(value)
    }
}

impl From<FermataError> for ScoreError {
    fn from(value: FermataError) -> Self {
        Self::Fermata(value)
    }
}
