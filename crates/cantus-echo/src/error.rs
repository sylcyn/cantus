//! Structured error types for `cantus-echo`.

use core::fmt;

use cantus_cadence::CadenceError;
use cantus_clef::ClefError;
use cantus_fermata::FermataError;
use cantus_tonic::TonicError;

/// Errors returned by `cantus-echo` server, client, storage, or protocol operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EchoError {
    /// Underlying `cantus-tonic` codec or migration error.
    Tonic(TonicError),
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
    /// Malformed or unexpected echo wire frame.
    Protocol(String),
    /// SQLite persistence or migration error.
    Storage(String),
}

impl From<TonicError> for EchoError {
    fn from(err: TonicError) -> Self {
        Self::Tonic(err)
    }
}

impl From<FermataError> for EchoError {
    fn from(err: FermataError) -> Self {
        Self::Fermata(err)
    }
}

impl From<ClefError> for EchoError {
    fn from(err: ClefError) -> Self {
        Self::Clef(err)
    }
}

impl From<CadenceError> for EchoError {
    fn from(err: CadenceError) -> Self {
        Self::Cadence(err)
    }
}

impl fmt::Display for EchoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tonic(e) => write!(f, "tonic error: {e}"),
            Self::Fermata(e) => write!(f, "fermata error: {e}"),
            Self::Clef(e) => write!(f, "clef error: {e}"),
            Self::Cadence(e) => write!(f, "cadence error: {e}"),
            Self::Config(msg) => write!(f, "echo configuration error: {msg}"),
            Self::Io(msg) => write!(f, "echo I/O error: {msg}"),
            Self::Protocol(msg) => write!(f, "echo protocol error: {msg}"),
            Self::Storage(msg) => write!(f, "echo storage error: {msg}"),
        }
    }
}

impl std::error::Error for EchoError {}
