//! Password replacement for an existing account that keeps its user ID and master key.
//!
//! The network ceremony around it lives in `cantus-echo`. Nothing here issues a session.

use cantus_fermata::{
    Argon2Params, EpochKey, OpaqueClientRegistration, OpaqueLoginFinish, OpaqueLoginRequest,
    OpaqueRegistrationRequest, PaddingProfile, UserMasterKey, VaultEnvelope, VaultRecipient,
    random_array,
};
use cantus_tonic::{OctaveId, OpusId, SecretBytes};

use crate::domain::auth::{
    BlindRegistrationStartResponse, OpaqueLoginChallenge, PasswordCredentialRecord,
    derive_vault_kek_from_export_key, opaque_credential_id, umk_envelope_context,
};
use crate::domain::entities::{UserRecord, Username};
use crate::domain::password::PasswordPolicy;
use crate::domain::recovery::{RecoveryReceipt, RecoveryTransition};
use crate::error::ClefError;
use crate::ports::store::ClefStore;
use crate::service::clef_service::ClefService;

/// Client side of a blind password replacement.
pub struct PasswordReplacement(OpaqueClientRegistration);

impl PasswordReplacement {
    /// Check the new password locally and blind it.
    pub fn start(
        password: &str,
        policy: &PasswordPolicy,
        username: &Username,
    ) -> Result<(Self, OpaqueRegistrationRequest), ClefError> {
        policy
            .validate(password, Some(username))
            .map_err(ClefError::PasswordPolicyViolation)?;
        let (inner, request) = OpaqueClientRegistration::start(password.as_bytes())?;
        Ok((Self(inner), request))
    }

    /// Seal the unchanged `master_key` under the new password as credential `version`.
    pub fn finish(
        self,
        response: &BlindRegistrationStartResponse,
        version: u64,
        master_key: &UserMasterKey,
        min_argon2_floor: Argon2Params,
    ) -> Result<PasswordCredentialRecord, ClefError> {
        response.argon2_params.meets_floor(min_argon2_floor)?;
        let (opus, octave, user) = (response.opus_id, response.octave_id, response.user_id);
        let (opaque_record, export_key) = self.0.finish_with_floor(
            &response.opaque_response,
            &opaque_credential_id(opus, octave, user),
            response.argon2_params,
            min_argon2_floor,
        )?;
        let kek = derive_vault_kek_from_export_key(&export_key)?;
        let encrypted_umk = VaultEnvelope::seal(
            &umk_envelope_context(opus, octave, user, version),
            master_key.as_bytes(),
            &[VaultRecipient::Epoch(&kek)],
            PaddingProfile::Bucket256,
        )?;
        Ok(PasswordCredentialRecord {
            user_id: user,
            argon2_params: response.argon2_params,
            opaque_record,
            encrypted_umk,
            credential_version: version,
        })
    }
}

/// Open the master key sealed in `credential` with a key from a completed password exchange.
pub fn open_credential_master_key(
    opus: OpusId,
    octave: OctaveId,
    credential: &PasswordCredentialRecord,
    vault_kek: &EpochKey,
) -> Result<UserMasterKey, ClefError> {
    let context = umk_envelope_context(
        opus,
        octave,
        credential.user_id,
        credential.credential_version,
    );
    let raw = VaultEnvelope::open_with_epoch(&context, &credential.encrypted_umk, vault_kek)?;
    Ok(UserMasterKey::from_bytes(SecretBytes::from_vec(raw))?)
}

impl<S: ClefStore> ClefService<S> {
    /// Evaluate a blinded replacement password for an account whose owner was already verified.
    pub fn evaluate_replacement_password(
        &self,
        user: &UserRecord,
        request: &OpaqueRegistrationRequest,
    ) -> Result<BlindRegistrationStartResponse, ClefError> {
        let id = opaque_credential_id(user.opus_id, user.octave_id, user.user_id);
        Ok(BlindRegistrationStartResponse {
            user_id: user.user_id,
            opus_id: user.opus_id,
            octave_id: user.octave_id,
            argon2_params: self.argon2_params,
            opaque_response: self.with_resolved_opaque_setup(|setup| {
                Ok(setup.evaluate_registration(request, &id)?)
            })?,
        })
    }

    /// Start a password exchange against a credential that is not stored yet. The returned sealed
    /// state only works with [`Self::finish_replacement_trial`], never with a login.
    pub fn begin_replacement_trial(
        &self,
        user: &UserRecord,
        credential: &PasswordCredentialRecord,
        request: &OpaqueLoginRequest,
        expires_at_ms: u64,
    ) -> Result<(OpaqueLoginChallenge, Vec<u8>), ClefError> {
        let id = opaque_credential_id(user.opus_id, user.octave_id, user.user_id);
        let challenge_id = random_array::<16>()?;
        let (ke2, sealed) = self.with_resolved_opaque_setup(|setup| {
            let (ke2, state) = setup.start_login(
                request,
                &credential.opaque_record,
                &id,
                credential.argon2_params,
            )?;
            Ok((ke2, setup.seal_login_state(&challenge_id, &state)?))
        })?;
        Ok((
            OpaqueLoginChallenge {
                challenge_id,
                user_id: user.user_id,
                opus_id: user.opus_id,
                octave_id: user.octave_id,
                ke2,
                expires_at_ms,
            },
            sealed,
        ))
    }

    /// Whether the client completed the trial exchange. Grants nothing.
    pub fn finish_replacement_trial(
        &self,
        challenge_id: &[u8; 16],
        sealed: &[u8],
        proof: &OpaqueLoginFinish,
    ) -> Result<(), ClefError> {
        let state = self.with_resolved_opaque_setup(|setup| {
            Ok(setup.open_login_state(challenge_id, sealed)?)
        })?;
        state
            .finish(proof)
            .map(|_| ())
            .map_err(|_| ClefError::AuthenticationFailed)
    }

    /// Commit an approved recovery, then clear login failures counted against the old password.
    pub fn commit_account_recovery(
        &self,
        transition: &RecoveryTransition,
        client_tag: Option<&[u8]>,
        now_ms: u64,
    ) -> Result<RecoveryReceipt, ClefError> {
        let receipt = self.store().commit_recovery(transition, now_ms)?;
        self.reset_login_failures(receipt.user_id, client_tag);
        Ok(receipt)
    }
}
