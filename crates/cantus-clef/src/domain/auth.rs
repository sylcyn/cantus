//! RFC 9807 `OPAQUE` password authentication (`Ristretto255-OPRF + Argon2id + 3DH`) and
//! Passkey credentials with optional PRF unlock.
//!
//! Plaintext passwords never cross the wire, never exist in server memory, and persisted database
//! rows contain **zero** offline-testable password verifiers without the server's separate
//! `oprf_seed`. Unknown or disabled accounts receive RFC 9807 fake `KE2` responses to eliminate
//! account enumeration.

use cantus_fermata::{
    Argon2Params, EnvelopeContext, EpochKey, KeyId, OpaqueClientLogin, OpaqueLoginFinish,
    OpaqueLoginRequest, OpaqueLoginResponse, OpaqueRegistrationRecord, OpaqueRegistrationRequest,
    OpaqueRegistrationResponse, PaddingProfile, UserMasterKey, VaultEnvelope, VaultRecipient,
    VerifyingKey, kdf_derive_key,
};
use cantus_tonic::codec::WireEncoder;
use cantus_tonic::secret::zeroize_slice;
use cantus_tonic::{OctaveId, OpusId, RecordId, SecretBytes, UserId};

use crate::error::ClefError;

/// Most passkeys one account may hold. Each new one makes a recovery in progress stale, so without
/// a limit someone who knows the password could keep the owner from ever finishing one.
pub const MAX_PASSKEYS_PER_USER: usize = 32;

const OPAQUE_VAULT_KEK_CTX: &str = "cantus.clef.v1.opaque.vault-kek";
const OPAQUE_VAULT_KEK_ID_CTX: &str = "cantus.clef.v1.opaque.vault-kek-id";
const PASSKEY_CHALLENGE_DOMAIN: &[u8] = b"cantus.clef.v1.passkey-assertion";
const PASSKEY_PRF_CTX: &str = "cantus.clef.v1.passkey-prf-kek";
const PASSKEY_PRF_ID_CTX: &str = "cantus.clef.v1.passkey-prf-kek-id";

/// Constructs the canonical 48-byte domain-bound `credential_id` binding `(OpusId, OctaveId, UserId)`
/// into every `OPAQUE` OPRF key, internal envelope MAC, and `3DH` transcript.
pub fn opaque_credential_id(opus_id: OpusId, octave_id: OctaveId, user_id: UserId) -> [u8; 48] {
    let mut out = [0u8; 48];
    out[0..16].copy_from_slice(opus_id.as_bytes());
    out[16..32].copy_from_slice(octave_id.as_bytes());
    out[32..48].copy_from_slice(user_id.as_bytes());
    out
}

/// Derives the client-only `vault_kek` (`EpochKey`) used to wrap/unwrap `UserMasterKey` from an
/// `OPAQUE` client `export_key`.
pub fn derive_vault_kek_from_export_key(export_key: &SecretBytes) -> Result<EpochKey, ClefError> {
    let mut kek_bytes = kdf_derive_key(OPAQUE_VAULT_KEK_CTX, export_key.as_slice());
    let kek_id_digest = kdf_derive_key(OPAQUE_VAULT_KEK_ID_CTX, export_key.as_slice());
    let mut kek_id = [0u8; 16];
    kek_id.copy_from_slice(&kek_id_digest[..16]);
    let vault_kek = EpochKey::from_bytes(
        KeyId::from_bytes(kek_id),
        1,
        SecretBytes::from_vec(kek_bytes.to_vec()),
    )?;
    zeroize_slice(&mut kek_bytes);
    Ok(vault_kek)
}

/// Constructs the canonical `EnvelopeContext` binding a user's wrapped `UserMasterKey`.
pub const fn umk_envelope_context(
    opus_id: OpusId,
    octave_id: OctaveId,
    user_id: UserId,
    version: u64,
) -> EnvelopeContext {
    EnvelopeContext {
        opus_id,
        octave_id,
        record_id: RecordId::from_bytes(*user_id.as_bytes()),
        version,
    }
}

/// Persisted server-side RFC 9807 `OPAQUE` password credential record.
///
/// Contains zero plaintext passwords and zero offline-testable password verifiers without the
/// server's separate `oprf_seed`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasswordCredentialRecord {
    /// Owning user identifier.
    pub user_id: UserId,
    /// `Argon2id` cost parameters bound into the user's `OPAQUE` record.
    pub argon2_params: Argon2Params,
    /// 128-byte RFC 9807 `OPAQUE` registration record (`client_pk`, `masking_key`, envelope).
    pub opaque_record: OpaqueRegistrationRecord,
    /// `UserMasterKey` sealed in a `Fermata` Vault envelope under client-only `vault_kek`.
    pub encrypted_umk: Vec<u8>,
    /// Monotonic credential version bound into the `encrypted_umk` AAD.
    pub credential_version: u64,
}

/// Mode 3 blind `OPAQUE` registration Step 1 request sent from client to server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlindRegistrationStartRequest {
    /// Target `Opus` identifier.
    pub opus_id: OpusId,
    /// Target `Octave` identifier.
    pub octave_id: OctaveId,
    /// Client-computed `BLAKE3` lookup hash of `(opus_id, lowercase_username)`.
    pub username_lookup_hash: [u8; 32],
    /// Blinded Ristretto255 password element `r * H(password)`.
    pub opaque_request: OpaqueRegistrationRequest,
}

/// Mode 3 blind `OPAQUE` registration Step 1 response returned by the server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlindRegistrationStartResponse {
    /// Newly allocated opaque 128-bit `UserId` bound into the `OPAQUE` credential ID.
    pub user_id: UserId,
    /// Target `Opus` identifier.
    pub opus_id: OpusId,
    /// Target `Octave` identifier.
    pub octave_id: OctaveId,
    /// `Argon2id` parameters configured by the server.
    pub argon2_params: Argon2Params,
    /// Server-evaluated Ristretto255 element & static `X25519` AKE public key.
    pub opaque_response: OpaqueRegistrationResponse,
}

/// Server-to-client `OPAQUE` login challenge (`KE2`) returned during Step 1 of password login.
///
/// For unknown or disabled users, the server returns an RFC 9807 fake `KE2` with identical
/// structure so Step 1 cannot enumerate accounts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpaqueLoginChallenge {
    /// Unique 16-byte challenge identifier.
    pub challenge_id: [u8; 16],
    /// Target opaque `UserId` (deterministic fake ID for unknown/disabled accounts).
    pub user_id: UserId,
    /// Owning `Opus` identifier.
    pub opus_id: OpusId,
    /// Owning `Octave` identifier.
    pub octave_id: OctaveId,
    /// RFC 9807 `KE2` message (`evaluated_element`, `masked_response`, `server_mac`, etc.).
    pub ke2: OpaqueLoginResponse,
    /// Challenge expiration timestamp in Unix milliseconds.
    pub expires_at_ms: u64,
}

/// Short-lived server state stored between `KE2` and `KE3` in `ClefStore`.
///
/// `sealed_state` is an `XChaCha20-Poly1305` ciphertext sealed under a key derived from the
/// server's separate `oprf_seed` with `challenge_id` as AAD—it never stores plaintext
/// `session_key`, `expected_client_mac`, or `is_fake` bytes in storage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredOpaqueChallenge {
    /// Unique 16-byte challenge identifier.
    pub challenge_id: [u8; 16],
    /// Target user identifier.
    pub user_id: UserId,
    /// Owning `Opus` identifier.
    pub opus_id: OpusId,
    /// Owning `Octave` identifier.
    pub octave_id: OctaveId,
    /// `XChaCha20-Poly1305`-sealed `OpaqueServerLoginState` bytes bound to `challenge_id`.
    pub sealed_state: Vec<u8>,
    /// Account session generation when the challenge was issued. Kept on the server.
    pub session_generation: u64,
    /// Challenge expiration timestamp in Unix milliseconds.
    pub expires_at_ms: u64,
}

/// Client-side ephemeral state for two-step RFC 9807 `OPAQUE` password login (`KE1 -> KE3`).
pub struct PendingPasswordLogin {
    inner: OpaqueClientLogin,
}

impl PendingPasswordLogin {
    /// Step 1 (client-side): blinds `password` onto Ristretto255 and produces `(state, KE1)`.
    pub fn start(password: &[u8]) -> Result<(Self, OpaqueLoginRequest), ClefError> {
        let (inner, ke1) = OpaqueClientLogin::start(password)?;
        Ok((Self { inner }, ke1))
    }

    /// Step 2 (client-side): enforces [`Argon2Params::MIN_PRODUCTION`], verifies `challenge.ke2`
    /// (envelope MAC + `server_mac`), derives the client-only `vault_kek`, and produces the `KE3`
    /// [`LoginProof`].
    ///
    /// For fast unit tests or explicitly constrained devices, use [`Self::finish_with_floor`].
    pub fn finish(
        self,
        challenge: &OpaqueLoginChallenge,
        totp_code: Option<u32>,
    ) -> Result<(LoginProof, EpochKey), ClefError> {
        self.finish_with_floor(challenge, totp_code, Argon2Params::MIN_PRODUCTION)
    }

    /// Step 2 (client-side) enforcing an explicit minimum acceptable [`Argon2Params`] floor before
    /// stretching the password.
    pub fn finish_with_floor(
        self,
        challenge: &OpaqueLoginChallenge,
        totp_code: Option<u32>,
        min_params: Argon2Params,
    ) -> Result<(LoginProof, EpochKey), ClefError> {
        let cred_id =
            opaque_credential_id(challenge.opus_id, challenge.octave_id, challenge.user_id);
        let (ke3, export_key, _session_key) = self
            .inner
            .finish_with_floor(&challenge.ke2, &cred_id, min_params)
            .map_err(|err| match err {
                cantus_fermata::FermataError::PasswordKdfFailed => ClefError::Fermata(err),
                _ => ClefError::AuthenticationFailed,
            })?;
        let vault_kek = derive_vault_kek_from_export_key(&export_key)?;
        Ok((
            LoginProof {
                challenge_id: challenge.challenge_id,
                ke3,
                totp_code,
                totp_recovery_code: None,
            },
            vault_kek,
        ))
    }
}

/// Client `OPAQUE` `KE3` proof submitted during Step 2 of password login.
#[derive(Clone, PartialEq, Eq)]
pub struct LoginProof {
    /// Identifier matching the issued [`OpaqueLoginChallenge`].
    pub challenge_id: [u8; 16],
    /// `3DH` mutual-authentication `client_mac` proving password & envelope key knowledge.
    pub ke3: OpaqueLoginFinish,
    /// Optional 6-digit TOTP MFA code (required if TOTP is enrolled and no recovery code is supplied).
    pub totp_code: Option<u32>,
    /// Optional single-use 28-character hyphenated TOTP recovery code
    /// (`XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX`) used when an authenticator device is unavailable.
    pub totp_recovery_code: Option<String>,
}

impl std::fmt::Debug for LoginProof {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LoginProof([REDACTED])")
    }
}

impl LoginProof {
    /// Fluent helper attaching a 6-digit TOTP authenticator code to this login proof.
    #[must_use]
    pub const fn with_totp_code(mut self, code: u32) -> Self {
        self.totp_code = Some(code);
        self
    }

    /// Fluent helper attaching a single-use hyphenated TOTP recovery code to this login proof.
    #[must_use]
    pub fn with_recovery_code(mut self, recovery_code: impl Into<String>) -> Self {
        self.totp_recovery_code = Some(recovery_code.into());
        self
    }
}

/// Short-lived challenge issued by the authority during Step 1 of Passkey login.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoginChallenge {
    /// Unique 16-byte challenge identifier.
    pub challenge_id: [u8; 16],
    /// Target user identifier.
    pub user_id: UserId,
    /// Owning `Opus` identifier.
    pub opus_id: OpusId,
    /// Owning `Octave` identifier.
    pub octave_id: OctaveId,
    /// Reserved salt field (zeroed for Passkey challenges).
    pub pw_salt: [u8; 16],
    /// Server `Argon2id` preset metadata.
    pub argon2_params: Argon2Params,
    /// Fresh 32-byte server challenge nonce.
    pub server_nonce: [u8; 32],
    /// Account session generation when the challenge was issued. Not sent to clients.
    pub session_generation: u64,
    /// Challenge expiration timestamp in Unix milliseconds.
    pub expires_at_ms: u64,
}

/// Persisted TOTP multi-factor record (shared secret sealed under a vault/broker key).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TotpCredentialRecord {
    /// Owning user identifier.
    pub user_id: UserId,
    /// `Fermata`-encrypted 20-byte TOTP secret.
    pub encrypted_secret: Vec<u8>,
    /// Highest verified TOTP time step (prevents replay attacks within the same window).
    pub last_used_step: Option<u64>,
    /// Whether TOTP is confirmed and actively required on login.
    pub enabled: bool,
}

/// Persisted Passkey credential supporting passwordless login and optional PRF vault unlock.
///
/// This is not `WebAuthn`. The key signs [`build_passkey_transcript`], never `authenticatorData`
/// and `clientDataJSON`, so a browser or platform authenticator cannot complete this login.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasskeyCredentialRecord {
    /// Authenticator-assigned credential ID.
    pub credential_id: Vec<u8>,
    /// Owning user identifier.
    pub user_id: UserId,
    /// Relying Party identifier (e.g., `"cantus.local"` or company domain).
    pub rp_id: String,
    /// `Ed25519` (COSE `-8`) public verifying key for the passkey authenticator.
    pub public_key: VerifyingKey,
    /// Monotonic signature counter for cloned-authenticator detection.
    pub sign_count: u32,
    /// Optional `UserMasterKey` sealed with a key derived from the authenticator's WebAuthn PRF output.
    pub prf_wrapped_umk: Option<Vec<u8>>,
    /// Creation timestamp in Unix milliseconds.
    pub created_at_ms: u64,
}

/// Client assertion submitted for Passkey authentication.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasskeyAssertion {
    /// Credential ID selected by the authenticator.
    pub credential_id: Vec<u8>,
    /// Identifier matching the issued challenge.
    pub challenge_id: [u8; 16],
    /// Fresh 32-byte client nonce.
    pub client_nonce: [u8; 32],
    /// Authenticator-reported monotonic signature counter.
    pub sign_count: u32,
    /// Signature over the canonical passkey challenge transcript.
    pub signature: [u8; 64],
}

/// Builds the canonical transcript signed by a Passkey authenticator.
pub fn build_passkey_transcript(
    rp_id: &str,
    challenge: &LoginChallenge,
    client_nonce: &[u8; 32],
    sign_count: u32,
) -> Result<Vec<u8>, ClefError> {
    let mut enc = WireEncoder::with_capacity(192);
    enc.write_bytes(PASSKEY_CHALLENGE_DOMAIN)?;
    enc.write_str(rp_id)?;
    enc.write_bytes(&challenge.challenge_id)?;
    enc.write_id16(challenge.opus_id.as_bytes());
    enc.write_id16(challenge.octave_id.as_bytes());
    enc.write_id16(challenge.user_id.as_bytes());
    enc.write_bytes(&challenge.server_nonce)?;
    enc.write_bytes(client_nonce)?;
    enc.write_u32(sign_count);
    Ok(enc.finish())
}

/// Derives a symmetric `EpochKey` from a 32-byte WebAuthn PRF extension output for passwordless vault unlock.
pub fn derive_passkey_prf_kek(prf_output: &[u8; 32]) -> Result<EpochKey, ClefError> {
    let mut kek = kdf_derive_key(PASSKEY_PRF_CTX, prf_output);
    let id_digest = kdf_derive_key(PASSKEY_PRF_ID_CTX, prf_output);
    let mut key_id = [0u8; 16];
    key_id.copy_from_slice(&id_digest[..16]);
    let res = EpochKey::from_bytes(
        KeyId::from_bytes(key_id),
        1,
        SecretBytes::from_vec(kek.to_vec()),
    );
    zeroize_slice(&mut kek);
    Ok(res?)
}

/// Wraps a [`UserMasterKey`] with a WebAuthn PRF output so a Passkey can unlock the E2EE vault offline.
pub fn wrap_umk_with_passkey_prf(
    opus_id: OpusId,
    octave_id: OctaveId,
    user_id: UserId,
    umk: &UserMasterKey,
    prf_output: &[u8; 32],
) -> Result<Vec<u8>, ClefError> {
    let kek = derive_passkey_prf_kek(prf_output)?;
    let ctx = umk_envelope_context(opus_id, octave_id, user_id, 0);
    Ok(VaultEnvelope::seal(
        &ctx,
        umk.as_bytes(),
        &[VaultRecipient::Epoch(&kek)],
        PaddingProfile::Bucket256,
    )?)
}

/// Unwraps a [`UserMasterKey`] using the authenticator's WebAuthn PRF output.
pub fn unwrap_umk_with_passkey_prf(
    opus_id: OpusId,
    octave_id: OctaveId,
    user_id: UserId,
    wrapped: &[u8],
    prf_output: &[u8; 32],
) -> Result<UserMasterKey, ClefError> {
    let kek = derive_passkey_prf_kek(prf_output)?;
    let ctx = umk_envelope_context(opus_id, octave_id, user_id, 0);
    let raw = VaultEnvelope::open_with_epoch(&ctx, wrapped, &kek)?;
    Ok(UserMasterKey::from_bytes(SecretBytes::from_vec(raw))?)
}
