//! Optional enterprise federation gateway (`federation` feature): OIDC, SAML 2.0, and SCIM 2.0.
//!
//! Provides fluent configuration builders while remaining 100% zero-dependency and compiled out
//! for standalone/home applications.

pub mod oidc;
pub mod saml;
pub mod scim;

use std::collections::BTreeMap;

use cantus_tonic::{OctaveId, OpusId, UserId};

use crate::domain::token::IdentityToken;
use crate::error::ClefError;
use crate::federation::oidc::{
    OidcProviderConfig, PendingOidcLogin, begin_oidc_login, verify_oidc_id_token, verify_oidc_state,
};
use crate::federation::saml::{
    Ed25519SamlVerifier, SamlAssertion, SamlIdpConfig, SamlReplayCache, SamlSignatureVerifier,
    verify_saml_assertion,
};
use crate::federation::scim::{
    FederatedUserBinding, ProvisionedScimUser, ScimDirectory, ScimGroup, ScimGroupDiff, ScimUser,
};
use crate::ports::store::ClefStore;
use crate::service::clef_service::ClefService;

/// Normalized identity claims verified from either an OIDC ID Token or a SAML 2.0 Assertion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FederatedIdentity {
    /// Local provider identifier (e.g., `"corp-oidc"`, `"corp-saml"`).
    pub provider_id: String,
    /// Immutable external subject identifier (`sub` / `NameID`).
    pub external_subject: String,
    /// Optional preferred username claim.
    pub preferred_username: Option<String>,
    /// Optional email claim.
    pub email: Option<String>,
    /// IdP-asserted group names.
    pub groups: Vec<String>,
}

/// Output of a verified enterprise SSO login (OIDC or SAML 2.0).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FederatedSession {
    /// Normalized claims verified from the `IdP`.
    pub identity: FederatedIdentity,
    /// Resolved internal opaque Cantus `UserId`.
    pub user_id: UserId,
    /// Offline-verifiable `Ed25519`-signed Cantus [`IdentityToken`].
    pub token: IdentityToken,
}

/// Fluent builder for [`FederationGateway`].
pub struct FederationGatewayBuilder {
    opus_id: OpusId,
    octave_id: OctaveId,
    oidc_providers: BTreeMap<String, OidcProviderConfig>,
    saml_idps: BTreeMap<String, SamlIdpConfig>,
    scim_bearer_hash: Option<[u8; 32]>,
}

impl FederationGatewayBuilder {
    /// Registers an `OpenID` Connect Identity Provider.
    #[must_use]
    pub fn add_oidc_provider(mut self, config: OidcProviderConfig) -> Self {
        self.oidc_providers
            .insert(config.provider_id.clone(), config);
        self
    }

    /// Registers a SAML 2.0 Identity Provider.
    #[must_use]
    pub fn add_saml_idp(mut self, config: SamlIdpConfig) -> Self {
        self.saml_idps.insert(config.provider_id.clone(), config);
        self
    }

    /// Configures the `BLAKE3` hash of the authorized SCIM 2.0 bearer token.
    #[must_use]
    pub const fn with_scim_bearer_hash(mut self, token_hash: [u8; 32]) -> Self {
        self.scim_bearer_hash = Some(token_hash);
        self
    }

    /// Convenience helper hashing a raw SCIM bearer secret via `BLAKE3`.
    #[must_use]
    pub fn with_scim_bearer_secret(mut self, raw_token: &str) -> Self {
        self.scim_bearer_hash = Some(ScimDirectory::hash_bearer_token(raw_token));
        self
    }

    /// Finalizes the [`FederationGateway`].
    #[must_use]
    pub fn build(self) -> FederationGateway {
        FederationGateway {
            opus_id: self.opus_id,
            octave_id: self.octave_id,
            oidc_providers: self.oidc_providers,
            saml_idps: self.saml_idps,
            saml_replay_cache: SamlReplayCache::default(),
            scim: ScimDirectory::new(self.scim_bearer_hash),
        }
    }
}

/// Unified enterprise SSO + SCIM gateway scoped to one `(OpusId, OctaveId)`.
pub struct FederationGateway {
    opus_id: OpusId,
    octave_id: OctaveId,
    oidc_providers: BTreeMap<String, OidcProviderConfig>,
    saml_idps: BTreeMap<String, SamlIdpConfig>,
    saml_replay_cache: SamlReplayCache,
    scim: ScimDirectory,
}

impl FederationGateway {
    /// Starts a fluent [`FederationGatewayBuilder`] for `(opus_id, octave_id)`.
    pub fn builder(opus_id: OpusId, octave_id: OctaveId) -> FederationGatewayBuilder {
        FederationGatewayBuilder {
            opus_id,
            octave_id,
            oidc_providers: BTreeMap::new(),
            saml_idps: BTreeMap::new(),
            scim_bearer_hash: None,
        }
    }

    /// Returns mutable access to the underlying [`ScimDirectory`].
    pub const fn scim_mut(&mut self) -> &mut ScimDirectory {
        &mut self.scim
    }

    /// Returns read-only access to the underlying [`ScimDirectory`].
    pub const fn scim(&self) -> &ScimDirectory {
        &self.scim
    }

    /// Starts an OIDC Authorization Code + PKCE (`S256`) login flow for `provider_id`.
    pub fn begin_oidc_login(&self, provider_id: &str) -> Result<PendingOidcLogin, ClefError> {
        let cfg = self
            .oidc_providers
            .get(provider_id)
            .ok_or(ClefError::NotFound)?;
        begin_oidc_login(cfg)
    }

    /// Verifies an OIDC callback against the originating [`PendingOidcLogin`] (enforcing constant-time
    /// CSRF `state` equality and mandatory `nonce` verification), ensures the bound Cantus user is
    /// active, and mints an offline-verifiable Cantus [`IdentityToken`].
    pub fn authenticate_oidc_callback<S: ClefStore>(
        &self,
        service: &ClefService<S>,
        pending: &PendingOidcLogin,
        returned_state: &str,
        compact_jwt: &str,
        now_secs: u64,
    ) -> Result<FederatedSession, ClefError> {
        verify_oidc_state(&pending.state, returned_state)?;
        self.authenticate_oidc(
            service,
            &pending.provider_id,
            compact_jwt,
            Some(pending.nonce.as_str()),
            now_secs,
        )
    }

    /// Verifies an OIDC compact `EdDSA` ID Token, ensures the bound Cantus user is active,
    /// and mints an offline-verifiable Cantus [`IdentityToken`].
    ///
    /// Prefer [`Self::authenticate_oidc_callback`] for interactive authorization-code flows so both
    /// CSRF `state` and `nonce` are enforced automatically.
    pub fn authenticate_oidc<S: ClefStore>(
        &self,
        service: &ClefService<S>,
        provider_id: &str,
        compact_jwt: &str,
        expected_nonce: Option<&str>,
        now_secs: u64,
    ) -> Result<FederatedSession, ClefError> {
        let cfg = self
            .oidc_providers
            .get(provider_id)
            .ok_or(ClefError::NotFound)?;
        let identity = verify_oidc_id_token(cfg, compact_jwt, expected_nonce, now_secs)?;
        self.issue_session_for_identity(service, identity, now_secs.saturating_mul(1_000))
    }

    /// Verifies a SAML 2.0 assertion using the default `Ed25519` verifier (blocking replays),
    /// ensures the bound Cantus user is active, and mints an offline-verifiable [`IdentityToken`].
    pub fn authenticate_saml<S: ClefStore>(
        &mut self,
        service: &ClefService<S>,
        provider_id: &str,
        assertion: &SamlAssertion,
        now_secs: u64,
    ) -> Result<FederatedSession, ClefError> {
        self.authenticate_saml_with_verifier(
            service,
            provider_id,
            assertion,
            &Ed25519SamlVerifier,
            now_secs,
        )
    }

    /// Verifies a SAML 2.0 assertion using a custom [`SamlSignatureVerifier`] (e.g., XML-DSig/RSA).
    pub fn authenticate_saml_with_verifier<S: ClefStore, V: SamlSignatureVerifier>(
        &mut self,
        service: &ClefService<S>,
        provider_id: &str,
        assertion: &SamlAssertion,
        verifier: &V,
        now_secs: u64,
    ) -> Result<FederatedSession, ClefError> {
        let cfg = self.saml_idps.get(provider_id).ok_or(ClefError::NotFound)?;
        let identity = verify_saml_assertion(
            cfg,
            assertion,
            verifier,
            &mut self.saml_replay_cache,
            now_secs,
        )?;
        self.issue_session_for_identity(service, identity, now_secs.saturating_mul(1_000))
    }

    /// Authorizes a SCIM bearer token and provisions a new user into `service`.
    pub fn scim_provision_user<S: ClefStore>(
        &mut self,
        bearer_token: &str,
        service: &ClefService<S>,
        provider_id: &str,
        scim_user: &ScimUser,
        now_ms: u64,
    ) -> Result<ProvisionedScimUser, ClefError> {
        self.scim.authorize_bearer(bearer_token)?;
        self.scim.provision_user(
            service,
            self.opus_id,
            self.octave_id,
            provider_id,
            scim_user,
            now_ms,
        )
    }

    /// Authorizes a SCIM bearer token, deactivates the federated binding, disables the underlying
    /// `ClefService` user (blocking password and passkey logins), and revokes all active sessions.
    pub fn scim_deprovision_user<S: ClefStore>(
        &mut self,
        bearer_token: &str,
        service: &ClefService<S>,
        provider_id: &str,
        external_id: &str,
        now_ms: u64,
    ) -> Result<UserId, ClefError> {
        self.scim.authorize_bearer(bearer_token)?;
        self.scim
            .deprovision_user_in_service(service, provider_id, external_id, now_ms)
    }

    /// Authorizes a SCIM bearer token and computes the exact group membership diff for rotation.
    pub fn scim_compute_group_diff<S: ClefStore>(
        &self,
        bearer_token: &str,
        service: &ClefService<S>,
        provider_id: &str,
        scim_group: &ScimGroup,
    ) -> Result<ScimGroupDiff, ClefError> {
        self.scim.authorize_bearer(bearer_token)?;
        self.scim
            .compute_group_membership_diff(service, provider_id, scim_group)
    }

    /// Looks up a user's current federated binding.
    pub fn resolve_binding(
        &self,
        provider_id: &str,
        external_id: &str,
    ) -> Option<&FederatedUserBinding> {
        self.scim.resolve_user(provider_id, external_id)
    }

    fn issue_session_for_identity<S: ClefStore>(
        &self,
        service: &ClefService<S>,
        identity: FederatedIdentity,
        now_ms: u64,
    ) -> Result<FederatedSession, ClefError> {
        let binding = self
            .scim
            .resolve_user(&identity.provider_id, &identity.external_subject)
            .ok_or(ClefError::Unauthorized)?;
        if !binding.active {
            return Err(ClefError::Unauthorized);
        }
        let token = service.issue_federated_token(binding.user_id, now_ms)?;
        Ok(FederatedSession {
            identity,
            user_id: binding.user_id,
            token,
        })
    }
}
