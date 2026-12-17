//! Zero-knowledge split-key password authentication and Passkey (WebAuthn + PRF) credentials.
//!
//! Plaintext passwords never cross the wire and never exist in server memory. The client derives
//! two independent keys locally via `Argon2id` + `BLAKE3`:
//! * `auth_signing_key` (`Ed25519`) — proves knowledge of the password via signed challenge-response.
//! * `vault_kek` (`EpochKey`) — unwraps the user's `UserMasterKey` strictly on the client after
//!   the server verifies the proof and optional TOTP MFA.

use cantus_core::codec::WireEncoder;
use cantus_core::secret::zeroize_slice;
use cantus_core::{OctaveId, OpusId, RecordId, SecretBytes, UserId};
use cantus_fermata::{
    Argon2Params, EnvelopeContext, EpochKey, KeyId, PaddingProfile, SigningKeyPair, UserMasterKey,
    VaultEnvelope, VaultRecipient, VerifyingKey, derive_password_key, kdf_derive_key, random_array,
};

use crate::error::ClefError;

const AUTH_SEED_CTX: &str = "cantus.clef.v1.zk-auth.ed25519-seed";
const VAULT_KEK_CTX: &str = "cantus.clef.v1.zk-auth.vault-kek";
const VAULT_KEK_ID_CTX: &str = "cantus.clef.v1.zk-auth.vault-kek-id";
const CHALLENGE_DOMAIN: &[u8] = b"cantus.clef.v1.login-challenge";
const PASSKEY_CHALLENGE_DOMAIN: &[u8] = b"cantus.clef.v1.passkey-assertion";
const PASSKEY_PRF_CTX: &str = "cantus.clef.v1.passkey-prf-kek";
const PASSKEY_PRF_ID_CTX: &str = "cantus.clef.v1.passkey-prf-kek-id";

/// Client-side derived key pair for zero-knowledge password authentication and vault unlocking.
pub struct DerivedPasswordMaterial {
    /// `Ed25519` keypair used strictly to sign server login challenges.
    pub auth_keypair: SigningKeyPair,
    /// Independent symmetric wrapping key used strictly to wrap/unwrap the `UserMasterKey`.
    pub vault_kek: EpochKey,
}

/// Derives independent authentication and vault-wrapping keys strictly on the client device.
pub fn derive_client_password_material(
    password: &[u8],
    salt: &[u8; 16],
    params: Argon2Params,
) -> Result<DerivedPasswordMaterial, ClefError> {
    let pw_root = derive_password_key(password, salt, params)?;

    let mut auth_seed = kdf_derive_key(AUTH_SEED_CTX, pw_root.as_slice());
    let auth_keypair = SigningKeyPair::from_seed(SecretBytes::from_vec(auth_seed.to_vec()))?;
    zeroize_slice(&mut auth_seed);

    let mut kek_bytes = kdf_derive_key(VAULT_KEK_CTX, pw_root.as_slice());
    let kek_id_digest = kdf_derive_key(VAULT_KEK_ID_CTX, pw_root.as_slice());
    let mut kek_id = [0u8; 16];
    kek_id.copy_from_slice(&kek_id_digest[..16]);
    let vault_kek = EpochKey::from_bytes(
        KeyId::from_bytes(kek_id),
        1,
        SecretBytes::from_vec(kek_bytes.to_vec()),
    )?;
    zeroize_slice(&mut kek_bytes);

    Ok(DerivedPasswordMaterial {
        auth_keypair,
        vault_kek,
    })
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

/// Persisted server-side zero-knowledge password verifier (contains zero plaintext or raw keys).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasswordCredentialRecord {
    /// Owning user identifier.
    pub user_id: UserId,
    /// Random 16-byte `Argon2id` salt.
    pub pw_salt: [u8; 16],
    /// `Argon2id` cost parameters used during registration.
    pub argon2_params: Argon2Params,
    /// Public `Ed25519` verifying key derived from the client's password.
    pub auth_verifying_key: VerifyingKey,
    /// `UserMasterKey` sealed in a `Fermata` Vault envelope under client-only `vault_kek`.
    pub encrypted_umk: Vec<u8>,
    /// Monotonic credential version bound into the `encrypted_umk` AAD.
    pub credential_version: u64,
}

/// Short-lived challenge issued by the authority during Step 1 of zero-knowledge login.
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
    /// User's `Argon2id` salt.
    pub pw_salt: [u8; 16],
    /// User's `Argon2id` cost parameters.
    pub argon2_params: Argon2Params,
    /// Fresh 32-byte server challenge nonce.
    pub server_nonce: [u8; 32],
    /// Challenge expiration timestamp in Unix milliseconds.
    pub expires_at_ms: u64,
}

/// Client-signed zero-knowledge proof submitted during Step 2 of login.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoginProof {
    /// Identifier matching the issued [`LoginChallenge`].
    pub challenge_id: [u8; 16],
    /// Fresh 32-byte client nonce mixed into the signed transcript.
    pub client_nonce: [u8; 32],
    /// `Ed25519` signature produced by the client's password-derived `auth_keypair`.
    pub signature: [u8; 64],
    /// Optional 6-digit TOTP MFA code (required if TOTP is enrolled and no recovery code is supplied).
    pub totp_code: Option<u32>,
    /// Optional single-use 28-character hyphenated TOTP recovery code
    /// (`XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX`) used when an authenticator device is unavailable.
    pub totp_recovery_code: Option<String>,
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

/// Builds the canonical transcript bytes signed during zero-knowledge password login.
pub fn build_login_transcript(
    challenge: &LoginChallenge,
    client_nonce: &[u8; 32],
) -> Result<Vec<u8>, ClefError> {
    let mut enc = WireEncoder::with_capacity(160);
    enc.write_bytes(CHALLENGE_DOMAIN)?;
    enc.write_bytes(&challenge.challenge_id)?;
    enc.write_id16(challenge.opus_id.as_bytes());
    enc.write_id16(challenge.octave_id.as_bytes());
    enc.write_id16(challenge.user_id.as_bytes());
    enc.write_bytes(&challenge.server_nonce)?;
    enc.write_bytes(client_nonce)?;
    Ok(enc.finish())
}

/// Client-side helper: computes a [`LoginProof`] and retains the client-only `vault_kek`.
pub fn prove_password_login(
    challenge: &LoginChallenge,
    password: &[u8],
    totp_code: Option<u32>,
) -> Result<(LoginProof, EpochKey), ClefError> {
    let derived =
        derive_client_password_material(password, &challenge.pw_salt, challenge.argon2_params)?;
    let client_nonce = random_array::<32>()?;
    let transcript = build_login_transcript(challenge, &client_nonce)?;
    let signature = derived.auth_keypair.sign(&transcript)?;

    Ok((
        LoginProof {
            challenge_id: challenge.challenge_id,
            client_nonce,
            signature,
            totp_code,
            totp_recovery_code: None,
        },
        derived.vault_kek,
    ))
}

/// Client-side helper enforcing a minimum acceptable [`Argon2Params`] floor (e.g.,
/// [`Argon2Params::MIN_PRODUCTION`]) against a potentially untrusted server's [`LoginChallenge`]
/// before deriving password keys and signing.
pub fn prove_password_login_with_floor(
    challenge: &LoginChallenge,
    password: &[u8],
    totp_code: Option<u32>,
    min_params: Argon2Params,
) -> Result<(LoginProof, EpochKey), ClefError> {
    challenge.argon2_params.meets_floor(min_params)?;
    prove_password_login(challenge, password, totp_code)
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

/// Persisted WebAuthn / Passkey credential supporting passwordless login and optional PRF vault unlock.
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
