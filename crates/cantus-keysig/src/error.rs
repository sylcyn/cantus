//! Structured error types for `cantus-keysig`.

use core::fmt;

use cantus_core::CoreError;

/// Errors returned by `cantus-keysig` policy encoding or management operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeysigError {
    /// Underlying canonical codec error.
    Core(CoreError),
    /// Encoded policy or tuple binary frame was invalid.
    InvalidEncoding,
}

impl From<CoreError> for KeysigError {
    fn from(err: CoreError) -> Self {
        Self::Core(err)
    }
}

impl fmt::Display for KeysigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Core(e) => write!(f, "core error: {e}"),
            Self::InvalidEncoding => f.write_str("invalid keysig binary payload"),
        }
    }
}

impl std::error::Error for KeysigError {}
