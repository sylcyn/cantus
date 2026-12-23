//! Structured error types for `cantus-clef`.

use core::fmt;

use cantus_fermata::FermataError;
use cantus_tonic::TonicError;

use crate::domain::password::PasswordViolation;

/// Errors returned by `cantus-clef` identity, authentication, and storage operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClefError {
    /// Underlying `cantus-tonic` codec or primitive error.
    Tonic(TonicError),
    /// Underlying `cantus-fermata` encryption or key error.
    Fermata(FermataError),
    /// Username did not meet syntactic requirements.
    InvalidUsername,
    /// Password failed one or more configured policy requirements.
    PasswordPolicyViolation(Vec<PasswordViolation>),
    /// Entity with the same unique identifier or username already exists.
    AlreadyExists,
    /// Requested entity, credential, or challenge does not exist.
    NotFound,
    /// Zero-knowledge credential proof or challenge verification failed.
    AuthenticationFailed,
    /// Account has TOTP MFA enabled and requires a valid TOTP code to finish login.
    TotpRequired,
    /// Supplied TOTP code did not match within the permitted time window.
    InvalidTotpCode,
    /// Supplied TOTP code was already consumed within its time step (replay rejected).
    TotpReplayDetected,
    /// Passkey signature or monotonic sign counter validation failed.
    PasskeyInvalid,
    /// `IdentityToken` has expired relative to the supplied clock timestamp.
    TokenExpired,
    /// `IdentityToken` failed canonical decoding or signature verification.
    TokenInvalid,
    /// Signed group/octave roster hash chain or admin signature was invalid.
    RosterChainInvalid,
    /// Caller lacked authority for the requested operation or account is disabled.
    Unauthorized,
    /// Octave Admin Escrow is not configured on the target `Octave`.
    EscrowNotEnabled,
    /// Underlying storage adapter error.
    Storage(String),
    /// Database schema migration or checksum validation error.
    MigrationFailed(String),
    /// Enterprise federation (OIDC, SAML 2.0, or SCIM 2.0) protocol or policy error.
    Federation(String),
    /// The account changed after it was read. Read it again and retry.
    StaleRevision,
    /// The account already has [`crate::MAX_PASSKEYS_PER_USER`] passkeys.
    TooManyPasskeys,
    /// An account counter reached its limit.
    CounterExhausted,
    /// Account or lookup key is temporarily rate-limited after repeated authentication failures.
    RateLimited,
}

impl From<TonicError> for ClefError {
    fn from(err: TonicError) -> Self {
        Self::Tonic(err)
    }
}

impl From<FermataError> for ClefError {
    fn from(err: FermataError) -> Self {
        Self::Fermata(err)
    }
}

impl fmt::Display for ClefError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tonic(e) => write!(f, "tonic error: {e}"),
            Self::Fermata(e) => write!(f, "fermata error: {e}"),
            Self::InvalidUsername => f.write_str("invalid username"),
            Self::PasswordPolicyViolation(vs) => {
                write!(f, "password violated {} policy rule(s)", vs.len())
            }
            Self::AlreadyExists => f.write_str("entity already exists"),
            Self::NotFound => f.write_str("entity not found"),
            Self::AuthenticationFailed => f.write_str("authentication failed"),
            Self::TotpRequired => f.write_str("TOTP multi-factor code required"),
            Self::InvalidTotpCode => f.write_str("invalid TOTP code"),
            Self::TotpReplayDetected => f.write_str("TOTP code already used in this time window"),
            Self::PasskeyInvalid => f.write_str("passkey assertion invalid"),
            Self::TokenExpired => f.write_str("identity token expired"),
            Self::TokenInvalid => f.write_str("identity token signature or format invalid"),
            Self::RosterChainInvalid => f.write_str("signed roster chain verification failed"),
            Self::Unauthorized => f.write_str("unauthorized operation"),
            Self::EscrowNotEnabled => f.write_str("octave admin escrow is not enabled"),
            Self::Storage(msg) => write!(f, "storage error: {msg}"),
            Self::MigrationFailed(msg) => write!(f, "migration error: {msg}"),
            Self::Federation(msg) => write!(f, "federation error: {msg}"),
            Self::StaleRevision => f.write_str("account changed, retry"),
            Self::TooManyPasskeys => f.write_str("the account has too many passkeys"),
            Self::CounterExhausted => f.write_str("account counter exhausted"),
            Self::RateLimited => {
                f.write_str("too many failed authentication attempts; retry later")
            }
        }
    }
}

impl std::error::Error for ClefError {}
