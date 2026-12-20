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
    /// A policy with this id is already present. Use `PolicyEngine::replace_policy` to replace
    /// it on purpose.
    DuplicatePolicyId(String),
    /// The policy statement with this id could never match: it lists no actions or no resource
    /// types. Use the explicit `"*"` wildcard to match everything.
    InvalidPolicy(String),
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
            Self::DuplicatePolicyId(id) => write!(f, "policy id '{id}' is already in use"),
            Self::InvalidPolicy(id) => write!(
                f,
                "policy '{id}' has no actions or no resource types (use \"*\" to match all)"
            ),
        }
    }
}

impl std::error::Error for KeysigError {}
