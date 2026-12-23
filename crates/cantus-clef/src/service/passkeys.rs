//! Passkey sign-in and activation at an account authority.
//!
//! The caller keeps each pending ceremony and gives it up here, so it works once at most.

use crate::domain::auth::PasskeyCredentialRecord;
use crate::error::ClefError;
use crate::ports::store::ClefStore;
use crate::service::clef_service::{AuthenticatedSession, ClefService};
use crate::webauthn::{Assertion, Authentication, Credential, Registration, RelyingParty};
use cantus_tonic::UserId;

/// Far above a real sealed master key or label.
const MAX_SEALED_LEN: usize = 4_096;

/// Everything a client sends about a credential it just created.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasskeyRegistration {
    /// Authenticator-assigned credential ID.
    pub credential_id: Vec<u8>,
    /// Original client data JSON.
    pub client_data: Vec<u8>,
    /// Original CBOR attestation object.
    pub attestation: Vec<u8>,
    /// Master key sealed under the credential's PRF output.
    pub sealed_master_key: Vec<u8>,
    /// Label sealed under a key derived from the master key.
    pub sealed_label: Vec<u8>,
}

/// A verified creation that can't sign in until [`ClefService::activate_passkey`] accepts it.
pub struct PasskeyCandidate {
    credential: Credential,
    sealed_master_key: Vec<u8>,
    sealed_label: Vec<u8>,
    revision: u64,
}

impl PasskeyCandidate {
    /// The account it was created for.
    pub fn owner(&self) -> UserId {
        self.credential.owner()
    }
}

impl<S: ClefStore> ClefService<S> {
    /// Start a sign-in for whichever account the user picks. `client_tag` names the peer for rate
    /// limits and is charged for the attempt.
    pub fn begin_passkey_login<'a>(
        &self,
        rp: &'a RelyingParty,
        client_tag: Option<&[u8]>,
        now_ms: u64,
    ) -> Result<Authentication<'a>, ClefError> {
        if let Some(tag) = client_tag {
            self.rate_limiter.check_client_allowed(tag, now_ms)?;
            self.rate_limiter.charge_login_begin(tag, now_ms)?;
        }
        rp.authenticate(None, now_ms)
    }

    /// Verify the assertion, advance the stored counter and issue a session. Every refusal of the
    /// credential is [`ClefError::PasskeyInvalid`].
    pub fn finish_passkey_login(
        &self,
        rp: &RelyingParty,
        pending: Authentication<'_>,
        assertion: &Assertion<'_>,
        client_tag: Option<&[u8]>,
        now_ms: u64,
    ) -> Result<AuthenticatedSession, ClefError> {
        if let Some(tag) = client_tag {
            self.rate_limiter.check_client_allowed(tag, now_ms)?;
        }
        let Some(record) = self.store.get_passkey(assertion.id)? else {
            if let Some(tag) = client_tag {
                self.rate_limiter.record_client_failure(tag, now_ms);
            }
            return Err(ClefError::PasskeyInvalid);
        };
        let user_id = record.user_id;
        self.rate_limiter
            .check_user_or_pair_allowed(user_id, client_tag, now_ms)?;
        let result = self.verify_login(rp, pending, assertion, record, now_ms);
        match &result {
            Ok(_) => self.rate_limiter.reset_user_or_pair(user_id, client_tag),
            Err(ClefError::PasskeyInvalid) => self
                .rate_limiter
                .record_user_and_client_failure(user_id, client_tag, now_ms),
            Err(_) => {}
        }
        result
    }

    fn verify_login(
        &self,
        rp: &RelyingParty,
        pending: Authentication<'_>,
        assertion: &Assertion<'_>,
        record: PasskeyCredentialRecord,
        now_ms: u64,
    ) -> Result<AuthenticatedSession, ClefError> {
        if record.rp_id != rp.domain() {
            return Err(ClefError::PasskeyInvalid);
        }
        let mut credential = rp.restore(
            record.user_id,
            &record.credential_id,
            &record.verification_state,
        )?;
        pending.finish(&mut credential, assertion, now_ms)?;
        let user = self
            .store
            .get_user(record.user_id)?
            .filter(|user| !user.disabled)
            .ok_or(ClefError::PasskeyInvalid)?;
        // A passkey doesn't replace a second factor the owner turned on.
        if self.has_second_factor(record.user_id)? {
            return Err(ClefError::PasskeyInvalid);
        }
        // Another sign-in or a removal may have come first.
        if !self.store.advance_passkey(
            &record.credential_id,
            &record.verification_state,
            &credential.verification_state(),
        )? {
            return Err(ClefError::PasskeyInvalid);
        }
        Ok(AuthenticatedSession {
            token: self.issue_identity_token(&user, now_ms)?,
            encrypted_umk: Some(record.sealed_master_key),
            credential_version: 0,
        })
    }

    fn has_second_factor(&self, user_id: UserId) -> Result<bool, ClefError> {
        let totp = self.store.get_totp_credential(user_id)?;
        Ok(totp.is_some_and(|totp| totp.enabled))
    }

    /// Start creating a passkey for `owner`, whom the caller has just authenticated. Returns the
    /// account revision to give to [`Self::stage_passkey`].
    pub fn begin_passkey_registration<'a>(
        &self,
        rp: &'a RelyingParty,
        owner: UserId,
        now_ms: u64,
    ) -> Result<(Registration<'a>, u64), ClefError> {
        let user = self
            .store
            .get_user(owner)?
            .filter(|user| !user.disabled)
            .ok_or(ClefError::Unauthorized)?;
        if self.has_second_factor(owner)? {
            return Err(ClefError::PasskeyInvalid);
        }
        Ok((rp.register(owner, now_ms)?, user.revision))
    }

    /// Verify the creation. Stores nothing.
    pub fn stage_passkey(
        &self,
        pending: Registration<'_>,
        request: PasskeyRegistration,
        revision: u64,
        now_ms: u64,
    ) -> Result<PasskeyCandidate, ClefError> {
        let sealed = [&request.sealed_master_key, &request.sealed_label];
        if sealed
            .iter()
            .any(|value| value.is_empty() || value.len() > MAX_SEALED_LEN)
        {
            return Err(ClefError::PasskeyInvalid);
        }
        Ok(PasskeyCandidate {
            credential: pending.finish(
                &request.credential_id,
                &request.client_data,
                &request.attestation,
                now_ms,
            )?,
            sealed_master_key: request.sealed_master_key,
            sealed_label: request.sealed_label,
            revision,
        })
    }

    /// Verify a second assertion by the candidate and store it, if the account hasn't changed since
    /// the registration began. The caller checks that its owner signed in recently.
    pub fn activate_passkey(
        &self,
        mut candidate: PasskeyCandidate,
        pending: Authentication<'_>,
        assertion: &Assertion<'_>,
        now_ms: u64,
    ) -> Result<(), ClefError> {
        pending.finish(&mut candidate.credential, assertion, now_ms)?;
        let record = PasskeyCredentialRecord {
            credential_id: candidate.credential.id().to_vec(),
            user_id: candidate.credential.owner(),
            rp_id: candidate.credential.domain().to_owned(),
            verification_state: candidate.credential.verification_state(),
            sealed_master_key: candidate.sealed_master_key,
            sealed_label: candidate.sealed_label,
            created_at_ms: now_ms,
        };
        if self.has_second_factor(record.user_id)? {
            return Err(ClefError::PasskeyInvalid);
        }
        self.store.save_passkey(&record, candidate.revision)
    }
}
