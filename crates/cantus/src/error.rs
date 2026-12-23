use cantus_cadence::CadenceError;
#[cfg(feature = "identity")]
use cantus_clef::ClefError;
use cantus_fermata::FermataError;
use std::fmt;

/// Failure at a local application boundary.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// The provider did not return a usable passkey secret.
    MissingPrf,
    /// The user cancelled the prompt or the authenticator was unavailable.
    PasskeyPrompt,
    /// The prompt was answered too late. Nothing changed, so ask again.
    PasskeyTimeout,
    /// This device holds no offline access for that sign-in method. Sign in online first.
    NoOfflineAccess,
    /// Transport failed. Reconnect without changing the trusted identity.
    RelayUnavailable,
    /// The pinned channel could not be verified. Check the endpoint and pin out of band.
    RelayIdentity,
    /// Relay request rejected or incompatible. Check configuration before retrying.
    Relay,
    /// The private recovery file could not be saved, read or verified. No account changed.
    KitStorage,
    /// The recovery file belongs to a different username. Nothing changed.
    AccountMismatch,
    /// The relay refused the recovery file or the request. Nothing changed.
    RecoveryRefused,
    /// The account change may have completed. Keep every recovery file and reconcile.
    OutcomeUnknown,
    /// The account was created, but the first sign-in failed. Sign in again.
    NeedsLogin(Box<Self>),
    /// The account was created and signed in, but this device could not be set up.
    /// Fix the local problem, then sign in again.
    NeedsBinding(Box<Self>),
    /// Encrypted archive exceeds the facade byte limit.
    ArchiveTooLarge,
    /// Archive or protection rejected.
    Recovery,
    /// Local schema or typed field mismatch.
    Schema(crate::SchemaError),
    /// Closed watch or a handle from a different session.
    InvalidWatch,
    /// Subscription count or requested window exceeds the session bound.
    WatchLimit,
    /// Permission denied.
    Denied,
    /// Missing, incompatible or expired policy.
    PolicyUnavailable,
    /// The record, policy or vault protection changed meanwhile.
    StaleRevision,
    /// Unsupported governed operation.
    UnsupportedOperation,
    /// Audit destination unavailable.
    AuditUnavailable,
    /// Audit queue full.
    OutboxFull,
    /// Invalid governance configuration.
    InvalidGovernance,

    /// The host could not protect or release the vault key. If this lasts, recover with the vault
    /// kit.
    ProtectorUnavailable,
    /// Invalid namespace, workspace or device.
    InvalidScope,
    /// Expected a persisted workspace.
    MissingStore,
    /// No matching entity in the requested collection and lifecycle state.
    NotFound,
    /// The requested destination is occupied.
    AlreadyProvisioned,
    /// The configured scope differs from the stored scope.
    ScopeMismatch,
    /// No supported application metadata. Use the original reader.
    UnsupportedLayout,
    /// The selected storage adapter was not compiled.
    UnsupportedFeature,
    /// Recovery kit text or file is damaged, incomplete or mistyped.
    InvalidRecoveryKit,
    /// Invalid local login, recovery kit or failed unlock.
    AuthenticationFailed,
    /// The session has reached its expiry.
    Expired,
    /// A field name must be nonempty.
    InvalidField,
    /// The host clock cannot provide a valid timestamp.
    Clock,
    #[cfg(feature = "identity")]
    /// Identity provisioning or verification failed.
    Identity(ClefError),
    /// A local record operation failed.
    Data(CadenceError),
    /// Key generation or sealing failed.
    Protection(FermataError),
    /// File access failed.
    Io(std::io::Error),
    #[cfg(feature = "sqlite")]
    /// Database operation failed.
    Sqlite(rusqlite::Error),
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::MissingPrf => "passkey provider did not return the required PRF output",
            Self::PasskeyPrompt => "passkey prompt cancelled or unavailable",
            Self::PasskeyTimeout => "passkey prompt took too long, try again",
            Self::NoOfflineAccess => "no offline access on this device, sign in online first",
            Self::RelayUnavailable => "Echo transport unavailable",
            Self::RelayIdentity => "Echo identity verification failed",
            Self::Relay => "Echo request rejected",
            Self::KitStorage => "recovery file could not be saved, read or verified",
            Self::AccountMismatch => "recovery file belongs to another username",
            Self::RecoveryRefused => "recovery refused, nothing changed",
            Self::OutcomeUnknown => {
                "outcome unknown, keep every recovery file and reconcile before retrying"
            }
            Self::NeedsLogin(error) => return write!(f, "account created, sign in again: {error}"),
            Self::NeedsBinding(error) => {
                return write!(f, "account created, but this device is not set up: {error}");
            }
            Self::ArchiveTooLarge => "archive exceeds the supported size",
            Self::Recovery => "archive verification failed",
            Self::Schema(error) => return error.fmt(f),
            Self::InvalidWatch => "watch closed or session changed",
            Self::WatchLimit => "watch requires a bounded page and an available subscription slot",
            Self::Denied => "permission denied",
            Self::PolicyUnavailable => "missing, incompatible or expired policy",
            Self::StaleRevision => "the record, policy or vault protection changed meanwhile",
            Self::UnsupportedOperation => "operation unavailable for this session",
            Self::AuditUnavailable => "audit destination unavailable",
            Self::OutboxFull => "audit queue full",
            Self::InvalidGovernance => "invalid governance configuration",

            Self::ProtectorUnavailable => "the vault key could not be protected or released here",
            Self::InvalidScope => "invalid workspace scope",
            Self::MissingStore => "workspace does not exist",
            Self::NotFound => "record not found",
            Self::AlreadyProvisioned => "workspace destination already exists",
            Self::ScopeMismatch => "workspace scope mismatch",
            Self::UnsupportedLayout => "unsupported workspace layout",
            Self::UnsupportedFeature => "storage adapter unavailable",
            Self::InvalidRecoveryKit => "recovery kit is incomplete or mistyped",
            Self::AuthenticationFailed => "authentication failed",
            Self::Expired => "session expired",
            Self::InvalidField => "invalid field name",
            Self::Clock => "invalid clock",
            #[cfg(feature = "identity")]
            Self::Identity(ClefError::PasswordPolicyViolation(_)) => "password is too weak",
            #[cfg(feature = "identity")]
            Self::Identity(ClefError::PasskeyInvalid) => "passkey response refused",
            #[cfg(feature = "identity")]
            Self::Identity(_) => "identity operation failed",
            Self::Data(_) => "record operation failed",
            Self::Protection(_) => "key operation failed",
            Self::Io(_) => "workspace file operation failed",
            #[cfg(feature = "sqlite")]
            Self::Sqlite(_) => "database operation failed",
        })
    }
}
impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Schema(e) => Some(e),
            Self::NeedsLogin(e) | Self::NeedsBinding(e) => Some(e),
            #[cfg(feature = "identity")]
            Self::Identity(e) => Some(e),
            Self::Data(e) => Some(e),
            Self::Protection(e) => Some(e),
            Self::Io(e) => Some(e),
            #[cfg(feature = "sqlite")]
            Self::Sqlite(e) => Some(e),
            _ => None,
        }
    }
}
macro_rules! from_error {
    ($e:ty,$kind:ident) => {
        impl From<$e> for Error {
            fn from(e: $e) -> Self {
                Self::$kind(e)
            }
        }
    };
}
from_error!(crate::SchemaError, Schema);
#[cfg(feature = "identity")]
from_error!(ClefError, Identity);
impl From<CadenceError> for Error {
    fn from(value: CadenceError) -> Self {
        match value {
            CadenceError::Schema(e) => Self::Schema(e),
            CadenceError::StaleRevision => Self::StaleRevision,
            CadenceError::OutboxFull => Self::OutboxFull,
            other => Self::Data(other),
        }
    }
}
from_error!(FermataError, Protection);
from_error!(std::io::Error, Io);
#[cfg(feature = "sqlite")]
from_error!(rusqlite::Error, Sqlite);
