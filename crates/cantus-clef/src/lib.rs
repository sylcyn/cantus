//! `cantus-clef` — Three-mode zero-knowledge identity, authentication, and multi-app vault broker.
//!
//! Organized strictly along Clean Architecture & DDD boundaries:
//! * [`domain`] — Pure entities (`Opus`, `Octave`, `Group`, `User`), `PasswordPolicy`, RFC 6238
//!   TOTP, Passkey PRF, offline-verifiable `IdentityToken`, and Admin-signed roster chains.
//! * [`ports`] — Storage-agnostic [`ClefStore`] trait (zero SQL or network imports).
//! * [`service`] — [`ClefService`] application use cases.
//! * [`adapters`] — Concrete adapters (`MemoryClefStore`, `LocalIdentityBroker`, and optional
//!   feature-gated `SqliteClefStore` with pure-Rust dialect migrations).
//! * `federation` *(optional feature)* — Zero-dependency OIDC (PKCE + `EdDSA` JWT), SAML 2.0,
//!   and SCIM 2.0 provisioning gateway. Tests use local fixtures. Verify interoperability
//!   with your identity provider before deployment.

pub mod adapters;
pub mod domain;
pub mod error;
#[cfg(feature = "federation")]
pub mod federation;
pub mod ports;
pub mod service;
#[cfg(feature = "webauthn")]
pub mod webauthn;

pub use adapters::ipc::{AppSessionGrant, LocalIdentityBroker};
#[cfg(not(target_arch = "wasm32"))]
pub use adapters::ipc::{
    IpcTokenScope, LocalIpcClient, LocalIpcDescriptor, LocalIpcServer, LocalIpcServerBuilder,
};
pub use adapters::memory::MemoryClefStore;
#[cfg(feature = "sqlite")]
pub use adapters::sqlite::{SharedSqliteConnection, SqliteClefStore};
pub use cantus_fermata::{
    EnvelopeMode, OpaqueLoginFinish, OpaqueLoginRequest, OpaqueLoginResponse,
    OpaqueRegistrationRecord, OpaqueRegistrationRequest, OpaqueRegistrationResponse,
    OpaqueServerSetup, RecoveryCode,
};
pub use cantus_tonic::{GroupId, OctaveId, OpusId, UserId};
pub use domain::auth::{
    BlindRegistrationStartRequest, BlindRegistrationStartResponse, LoginProof,
    MAX_PASSKEYS_PER_USER, OpaqueLoginChallenge, PasskeyCredentialRecord, PasswordCredentialRecord,
    PendingPasswordLogin, StoredOpaqueChallenge, TotpCredentialRecord, derive_passkey_prf_kek,
    opaque_credential_id,
};
pub use domain::entities::{
    AttributeValue, GroupRecord, MAX_PROFILE_BYTES, OctaveRecord, OpusRecord, UserProfile,
    UserRecord, Username,
};
pub use domain::password::{PasswordPolicy, PasswordViolation};
pub use domain::recovery::{
    RecoveryAccount, RecoveryPurpose, RecoveryReceipt, RecoveryRecord, RecoveryTransition,
    SecurityEvent,
};
pub use domain::roster::{
    RosterEventKind, SignedRosterEvent, VerifiedRosterState, WrappedEpochGrant,
    replay_and_verify_roster, replay_and_verify_roster_pinned, unwrap_epoch_key_grant,
    verify_roster_chain,
};
pub use domain::token::{IdentityClaims, IdentityToken, MAX_TOKEN_CLOCK_SKEW_MS, MAX_TOKEN_GROUPS};
pub use domain::totp::{TotpConfig, TotpSecret};
pub use error::ClefError;
#[cfg(feature = "federation")]
pub use federation::{
    FederatedIdentity, FederatedSession, FederationGateway, FederationGatewayBuilder,
};
pub use ports::store::ClefStore;
pub use service::clef_service::{
    AuthenticatedSession, BlindRegistrationPayload, ClefService, CreateGroupRequest, CreatedGroup,
    DEFAULT_TOKEN_TTL_MS, OpaqueRegistrationClient, RegisterUserRequest, RegisteredUser,
    RotatedGroupEpoch,
};
#[cfg(feature = "webauthn")]
pub use service::passkeys::{PasskeyCandidate, PasskeyRegistration};
pub use service::recovery::{PasswordReplacement, open_credential_master_key};

/// Operating mode for the `Clef` identity provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ClefMode {
    /// Standalone embedded local encrypted store inside a single application.
    Embedded,
    /// Shared local IPC vault broker for multi-application offline authentication on one device.
    LocalBroker,
    /// Network identity node (`cantus-echo`) serving a home LAN or multi-location organization.
    NetworkNode,
}
