//! Zero-dependency SAML 2.0 assertion contract, replay protection, and fluent `IdP` configuration.
//!
//! Includes a built-in `Ed25519` canonical assertion signer/verifier plus a pluggable
//! [`SamlSignatureVerifier`] port so enterprise apps integrating XML-DSig/RSA `IdPs` can bridge
//! signatures without coupling `cantus-clef` to external XML/ASN.1 crates.

use std::collections::BTreeMap;

use cantus_fermata::{SigningKeyPair, VerifyingKey};
use cantus_tonic::codec::WireEncoder;

use crate::error::ClefError;
use crate::federation::FederatedIdentity;

const SAML_SIGN_DOMAIN: &[u8] = b"cantus.clef.federation.saml2.v1";
const MAX_SAML_REPLAY_CACHE_ENTRIES: usize = 16_384;

/// Configuration for a trusted SAML 2.0 Identity Provider.
#[derive(Debug, Clone)]
pub struct SamlIdpConfig {
    /// Unique local provider identifier (e.g., `"corp-saml"`, `"idp-saml"`).
    pub provider_id: String,
    /// Expected `IdP` `EntityID` / `Issuer`.
    pub issuer_entity_id: String,
    /// Expected Service Provider `AudienceRestriction` URI.
    pub expected_audience: String,
    /// Built-in `Ed25519` verifying key (optional when using a custom [`SamlSignatureVerifier`]).
    pub verifying_key: Option<VerifyingKey>,
    /// Allowed clock skew in seconds (defaults to `60`).
    pub max_clock_skew_secs: u64,
}

/// Fluent builder for [`SamlIdpConfig`].
pub struct SamlIdpConfigBuilder {
    provider_id: String,
    issuer_entity_id: String,
    expected_audience: Option<String>,
    verifying_key: Option<VerifyingKey>,
    max_clock_skew_secs: u64,
}

impl SamlIdpConfig {
    /// Starts a fluent builder for a SAML 2.0 `IdP` configuration.
    pub fn builder(
        provider_id: impl Into<String>,
        issuer_entity_id: impl Into<String>,
    ) -> SamlIdpConfigBuilder {
        SamlIdpConfigBuilder {
            provider_id: provider_id.into(),
            issuer_entity_id: issuer_entity_id.into(),
            expected_audience: None,
            verifying_key: None,
            max_clock_skew_secs: 60,
        }
    }
}

impl SamlIdpConfigBuilder {
    /// Sets the expected Service Provider audience URI.
    #[must_use]
    pub fn expected_audience(mut self, audience: impl Into<String>) -> Self {
        self.expected_audience = Some(audience.into());
        self
    }

    /// Sets the `Ed25519` verifying key for canonical SAML assertion signatures.
    #[must_use]
    pub const fn signing_key(mut self, verifying_key: VerifyingKey) -> Self {
        self.verifying_key = Some(verifying_key);
        self
    }

    /// Sets allowed clock skew in seconds.
    #[must_use]
    pub const fn max_clock_skew_secs(mut self, secs: u64) -> Self {
        self.max_clock_skew_secs = secs;
        self
    }

    /// Builds a validated [`SamlIdpConfig`].
    pub fn build(self) -> Result<SamlIdpConfig, ClefError> {
        let expected_audience = self.expected_audience.ok_or_else(|| {
            ClefError::Federation("SAML expected_audience is required".to_owned())
        })?;
        Ok(SamlIdpConfig {
            provider_id: self.provider_id,
            issuer_entity_id: self.issuer_entity_id,
            expected_audience,
            verifying_key: self.verifying_key,
            max_clock_skew_secs: self.max_clock_skew_secs,
        })
    }
}

/// Normalized SAML 2.0 assertion ready for signature, time-window, audience, and replay verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SamlAssertion {
    /// Globally unique assertion identifier (`ID` attribute, tracked against replay attacks).
    pub assertion_id: String,
    /// Asserting `IdP` `Issuer` entity ID.
    pub issuer: String,
    /// Target Service Provider `AudienceRestriction`.
    pub audience: String,
    /// Subject `NameID` uniquely identifying the user at the `IdP`.
    pub subject_name_id: String,
    /// Earliest valid Unix timestamp (`NotBefore`).
    pub not_before_secs: u64,
    /// Expiration Unix timestamp (`NotOnOrAfter`).
    pub not_on_or_after_secs: u64,
    /// Extracted SAML attribute map (e.g., `"username"`, `"email"`).
    pub attributes: BTreeMap<String, String>,
    /// Extracted SAML group memberships.
    pub groups: Vec<String>,
    /// Raw signature bytes (e.g., 64-byte `Ed25519` or external XML-DSig bytes).
    pub signature: Vec<u8>,
}

impl SamlAssertion {
    /// Produces the canonical signed byte transcript for this assertion.
    pub fn canonical_signing_bytes(&self) -> Result<Vec<u8>, ClefError> {
        let mut enc = WireEncoder::new();
        enc.write_bytes(SAML_SIGN_DOMAIN)?;
        enc.write_str(&self.assertion_id)?;
        enc.write_str(&self.issuer)?;
        enc.write_str(&self.audience)?;
        enc.write_str(&self.subject_name_id)?;
        enc.write_u64(self.not_before_secs);
        enc.write_u64(self.not_on_or_after_secs);
        let attr_count = u32::try_from(self.attributes.len())
            .map_err(|_| ClefError::Federation("too many SAML attributes".to_owned()))?;
        enc.write_array_header(attr_count);
        for (k, v) in &self.attributes {
            enc.write_str(k)?;
            enc.write_str(v)?;
        }
        let group_count = u32::try_from(self.groups.len())
            .map_err(|_| ClefError::Federation("too many SAML groups".to_owned()))?;
        enc.write_array_header(group_count);
        for g in &self.groups {
            enc.write_str(g)?;
        }
        Ok(enc.finish())
    }

    /// Signs this assertion using an `Ed25519` [`SigningKeyPair`].
    pub fn sign_ed25519(&mut self, signing_key: &SigningKeyPair) -> Result<(), ClefError> {
        let transcript = self.canonical_signing_bytes()?;
        self.signature = signing_key.sign(&transcript)?.to_vec();
        Ok(())
    }
}

/// Pluggable signature verifier for SAML 2.0 assertions (supports external XML-DSig bridges).
pub trait SamlSignatureVerifier {
    /// Verifies `assertion.signature` against `config`.
    fn verify(&self, config: &SamlIdpConfig, assertion: &SamlAssertion) -> Result<(), ClefError>;
}

/// Default `Ed25519` verifier using `cantus-fermata`.
#[derive(Debug, Default, Clone, Copy)]
pub struct Ed25519SamlVerifier;

impl SamlSignatureVerifier for Ed25519SamlVerifier {
    fn verify(&self, config: &SamlIdpConfig, assertion: &SamlAssertion) -> Result<(), ClefError> {
        let vk = config.verifying_key.ok_or_else(|| {
            ClefError::Federation("SAML IdP has no Ed25519 signing_key".to_owned())
        })?;
        let sig: [u8; 64] = assertion.signature.as_slice().try_into().map_err(|_| {
            ClefError::Federation("invalid SAML Ed25519 signature length".to_owned())
        })?;
        let transcript = assertion.canonical_signing_bytes()?;
        vk.verify(&transcript, &sig)
            .map_err(|_| ClefError::Federation("SAML assertion signature invalid".to_owned()))
    }
}

/// Bounded, expiry-pruned stateful SAML assertion replay cache preventing intercepted assertions
/// from being re-submitted while capping long-running process memory.
#[derive(Debug, Default)]
pub struct SamlReplayCache {
    seen_until_secs: BTreeMap<String, u64>,
}

impl SamlReplayCache {
    /// Returns the number of currently retained unexpired assertion IDs in the cache.
    pub fn len(&self) -> usize {
        self.seen_until_secs.len()
    }

    /// Returns `true` if no assertion IDs are currently tracked.
    pub fn is_empty(&self) -> bool {
        self.seen_until_secs.is_empty()
    }

    /// Removes all tracked assertion IDs whose validity window has elapsed (`expires_at <= now_secs`).
    pub fn prune_expired(&mut self, now_secs: u64) {
        self.seen_until_secs
            .retain(|_, expires_at| *expires_at > now_secs);
    }

    /// Records `assertion_id` as consumed without an expiration timestamp (retained until cleared).
    pub fn record_once(&mut self, assertion_id: &str) -> Result<(), ClefError> {
        self.record_once_until(assertion_id, u64::MAX, 0)
    }

    /// Prunes expired entries relative to `now_secs`, rejects replayed or empty `assertion_id`s,
    /// enforces the maximum cache cap (failing closed if full of active unexpired assertions), and
    /// records `assertion_id` until `expires_at_secs`.
    pub fn record_once_until(
        &mut self,
        assertion_id: &str,
        expires_at_secs: u64,
        now_secs: u64,
    ) -> Result<(), ClefError> {
        if assertion_id.is_empty() {
            return Err(ClefError::Federation("empty SAML assertion_id".to_owned()));
        }
        self.prune_expired(now_secs);
        if self.seen_until_secs.contains_key(assertion_id) {
            return Err(ClefError::Federation(
                "replayed SAML assertion detected".to_owned(),
            ));
        }
        if self.seen_until_secs.len() >= MAX_SAML_REPLAY_CACHE_ENTRIES {
            return Err(ClefError::Federation(
                "SAML replay cache capacity exceeded".to_owned(),
            ));
        }
        self.seen_until_secs
            .insert(assertion_id.to_owned(), expires_at_secs);
        Ok(())
    }
}

/// Verifies a [`SamlAssertion`] against `config`, `verifier`, `replay_cache`, and `now_secs`.
pub fn verify_saml_assertion<V: SamlSignatureVerifier>(
    config: &SamlIdpConfig,
    assertion: &SamlAssertion,
    verifier: &V,
    replay_cache: &mut SamlReplayCache,
    now_secs: u64,
) -> Result<FederatedIdentity, ClefError> {
    if assertion.issuer != config.issuer_entity_id {
        return Err(ClefError::Federation("SAML issuer mismatch".to_owned()));
    }
    if assertion.audience != config.expected_audience {
        return Err(ClefError::Federation("SAML audience mismatch".to_owned()));
    }
    if now_secs.saturating_add(config.max_clock_skew_secs) < assertion.not_before_secs {
        return Err(ClefError::Federation(
            "SAML assertion not yet valid".to_owned(),
        ));
    }
    let valid_until_secs = assertion
        .not_on_or_after_secs
        .saturating_add(config.max_clock_skew_secs);
    if now_secs >= valid_until_secs {
        return Err(ClefError::TokenExpired);
    }

    verifier.verify(config, assertion)?;
    replay_cache.record_once_until(&assertion.assertion_id, valid_until_secs, now_secs)?;

    Ok(FederatedIdentity {
        provider_id: config.provider_id.clone(),
        external_subject: assertion.subject_name_id.clone(),
        preferred_username: assertion.attributes.get("username").cloned(),
        email: assertion.attributes.get("email").cloned(),
        groups: assertion.groups.clone(),
    })
}
