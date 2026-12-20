//! Structured error types for `cantus-keysig`.

use core::fmt;

use cantus_tonic::TonicError;

/// Errors returned by `cantus-keysig` policy encoding or management operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeysigError {
    /// Underlying canonical codec error.
    Tonic(TonicError),
    /// Encoded policy or tuple binary frame was invalid.
    InvalidEncoding,
}

impl From<TonicError> for KeysigError {
    fn from(err: TonicError) -> Self {
        Self::Tonic(err)
    }
}

impl fmt::Display for KeysigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tonic(e) => write!(f, "tonic error: {e}"),
            Self::InvalidEncoding => f.write_str("invalid keysig binary payload"),
        }
    }
}

impl std::error::Error for KeysigError {}
