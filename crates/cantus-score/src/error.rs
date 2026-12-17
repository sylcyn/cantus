//! Structured error types for `cantus-score`.

use core::fmt;

use cantus_core::CoreError;
use cantus_fermata::FermataError;

/// Errors returned by `cantus-score` audit logging, verification, sink I/O, and retention compaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScoreError {
    /// Core codec or migration failure.
    Core(CoreError),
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
    /// Invalid or unsupported wire payload.
    InvalidEncoding,
}

impl fmt::Display for ScoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Core(e) => write!(f, "core error: {e}"),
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
            Self::InvalidEncoding => f.write_str("invalid audit binary encoding"),
        }
    }
}

impl std::error::Error for ScoreError {}

impl From<CoreError> for ScoreError {
    fn from(value: CoreError) -> Self {
        Self::Core(value)
    }
}

impl From<FermataError> for ScoreError {
    fn from(value: FermataError) -> Self {
        Self::Fermata(value)
    }
}
