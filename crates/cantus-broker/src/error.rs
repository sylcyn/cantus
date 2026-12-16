//! Structured error types for `cantus-broker`.

use core::fmt;

use cantus_cadence::CadenceError;
use cantus_clef::ClefError;
use cantus_core::CoreError;
use cantus_fermata::FermataError;

/// Errors returned by `cantus-broker` server, client, storage, or protocol operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BrokerError {
    /// Underlying `cantus-core` codec or migration error.
    Core(CoreError),
    /// Underlying `cantus-fermata` cryptography or Noise channel error.
    Fermata(FermataError),
    /// Underlying `cantus-clef` identity or authentication error.
    Clef(ClefError),
    /// Underlying `cantus-cadence` sync or wire framing error.
    Cadence(CadenceError),
    /// Invalid builder or CLI configuration.
    Config(String),
    /// Network or TCP I/O error.
    Io(String),
    /// Malformed or unexpected broker wire frame.
    Protocol(String),
    /// SQLite persistence or migration error.
    Storage(String),
}

impl From<CoreError> for BrokerError {
    fn from(err: CoreError) -> Self {
        Self::Core(err)
    }
}

impl From<FermataError> for BrokerError {
    fn from(err: FermataError) -> Self {
        Self::Fermata(err)
    }
}

impl From<ClefError> for BrokerError {
    fn from(err: ClefError) -> Self {
        Self::Clef(err)
    }
}

impl From<CadenceError> for BrokerError {
    fn from(err: CadenceError) -> Self {
        Self::Cadence(err)
    }
}

impl fmt::Display for BrokerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Core(e) => write!(f, "core error: {e}"),
            Self::Fermata(e) => write!(f, "fermata error: {e}"),
            Self::Clef(e) => write!(f, "clef error: {e}"),
            Self::Cadence(e) => write!(f, "cadence error: {e}"),
            Self::Config(msg) => write!(f, "broker configuration error: {msg}"),
            Self::Io(msg) => write!(f, "broker I/O error: {msg}"),
            Self::Protocol(msg) => write!(f, "broker protocol error: {msg}"),
            Self::Storage(msg) => write!(f, "broker storage error: {msg}"),
        }
    }
}

impl std::error::Error for BrokerError {}
