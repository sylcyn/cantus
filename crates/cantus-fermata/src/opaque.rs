//! Augmented PAKE modeled on RFC 9807 `OPAQUE` (`Ristretto255-OPRF` + `Argon2id` + `3DH` AKE),
//! instantiated over `BLAKE3` rather than SHA-512/HKDF (not wire-interoperable with third-party
//! SHA-512 RFC 9807 clients).
//!
//! Protects user passwords against BOTH server eavesdropping AND offline dictionary cracking on
//! stolen database dumps:
//! * The server never sees plaintext passwords (only blinded Ristretto255 points `r * H(password)`).
//! * Persisted database records contain **zero** offline-testable password verifiers without the
//!   server's separate `oprf_seed`.
//! * Unknown or disabled accounts take a fake `KE2` path that produces messages of the same sizes
//!   and runs the same sequence of primitive operations as a real login: one OPRF evaluation, the
//!   same `BLAKE3` KDF calls, three RNG draws, one `X25519` key generation plus one public-key
//!   derivation, and three `X25519` DH computations (the real path derives and discards the fake
//!   record values so the counts stay equal). Only the kind and number of operations are matched;
//!   memory access patterns, allocations, and the caller's record lookup are not. Callers must
//!   also equalise storage access (lookups and challenge writes) and rate-limit behaviour between
//!   real and fake accounts.
//! * `3DH` mutual authentication binds application context, `KE1`, `KE2`, `credential_id`, and
//!   `Argon2Params` into `server_mac`, `client_mac`, and a shared `session_key` returned to both
//!   client and server.

use core::fmt;

use cantus_tonic::SecretBytes;
use cantus_tonic::codec::{WireDecoder, WireEncoder};
use cantus_tonic::secret::{ct_eq, zeroize_slice};

use crate::error::FermataError;
use crate::prim::{
    self, AEAD_NONCE_LEN, Argon2Params, HASH_LEN, SYMMETRIC_KEY_LEN, X25519_KEY_LEN,
};

const OPAQUE_WIRE_MAGIC: &[u8; 4] = b"CTOP";
const OPAQUE_WIRE_VERSION: u8 = 1;

const CTX_SETUP_OPRF_SEED: &str = "cantus.opaque.v1.setup.oprf-seed";
const CTX_SETUP_AKE_SK: &str = "cantus.opaque.v1.setup.server-ake-sk";
const CTX_OPRF_FINALIZE: &str = "cantus.opaque.v1.oprf-finalize";
const CTX_MHF_SALT: &str = "cantus.opaque.v1.mhf-salt";
const CTX_RANDOMIZED_PWD: &str = "cantus.opaque.v1.randomized-pwd";
const CTX_MASKING_KEY: &str = "cantus.opaque.v1.masking-key";
const CTX_AUTH_KEY: &str = "cantus.opaque.v1.auth-key";
const CTX_EXPORT_KEY: &str = "cantus.opaque.v1.export-key";
const CTX_CLIENT_AKE_SK: &str = "cantus.opaque.v1.client-ake-sk";
const CTX_CREDENTIAL_MASK: &str = "cantus.opaque.v1.credential-mask";
const CTX_ENVELOPE_MAC_DOMAIN: &[u8] = b"cantus.opaque.v1.envelope-mac\0";
const CTX_PREAMBLE_DOMAIN: &[u8] = b"cantus.opaque.v1.3dh-preamble\0";
const OPAQUE_APP_CONTEXT: &[u8] = b"cantus-clef-opaque-v1";
const CTX_AKE_KM2: &str = "cantus.opaque.v1.3dh.km2";
const CTX_AKE_KM3: &str = "cantus.opaque.v1.3dh.km3";
const CTX_AKE_SESSION_KEY: &str = "cantus.opaque.v1.3dh.session-key";
const CTX_FAKE_MASKING_KEY: &str = "cantus.opaque.v1.fake-masking-key";
const CTX_FAKE_CLIENT_SK: &str = "cantus.opaque.v1.fake-client-sk";
const CTX_LOGIN_STATE_SEAL: &str = "cantus.opaque.v1.login-state-seal";
const LOGIN_STATE_AAD_DOMAIN: &[u8] = b"cantus.opaque.v1.login-state-aad\0";

/// Length in bytes of an OPAQUE masked credential response (`server_pk || nonce || auth_tag`).
pub const OPAQUE_MASKED_RESPONSE_LEN: usize = 96;

/// Long-term server secret setup for RFC 9807 `OPAQUE` (`oprf_seed` + static `X25519` AKE keypair).
///
/// Store `OpaqueServerSetup` in the server's sealed key bundle strictly separate from user
/// database tables so a database dump alone cannot mount offline password dictionary attacks.
pub struct OpaqueServerSetup {
    oprf_seed: SecretBytes,
    server_ake_sk: SecretBytes,
    server_ake_pk: [u8; X25519_KEY_LEN],
}

impl OpaqueServerSetup {
    /// Generates a fresh CSPRNG `OpaqueServerSetup`.
    pub fn generate() -> Result<Self, FermataError> {
        let mut raw_seed = prim::random_array::<32>()?;
        let oprf_seed = SecretBytes::from_vec(raw_seed.to_vec());
        zeroize_slice(&mut raw_seed);
        let (server_secret, server_public) = prim::x25519_keygen()?;
        Ok(Self {
            oprf_seed,
            server_ake_sk: server_secret,
            server_ake_pk: server_public,
        })
    }

    /// Reconstructs an `OpaqueServerSetup` from raw 32-byte `oprf_seed` and `server_ake_sk`.
    pub fn from_parts(
        oprf_seed: SecretBytes,
        server_ake_sk: SecretBytes,
    ) -> Result<Self, FermataError> {
        if oprf_seed.len() != 32 || server_ake_sk.len() != X25519_KEY_LEN {
            return Err(FermataError::InvalidKeyMaterial);
        }
        let server_public = prim::x25519_public_from_secret(server_ake_sk.as_slice())?;
        Ok(Self {
            oprf_seed,
            server_ake_sk,
            server_ake_pk: server_public,
        })
    }

    /// Deterministically derives an `OpaqueServerSetup` from high-entropy server root key material
    /// (e.g., an authority signing key seed + TOTP seal key).
    pub fn derive_deterministic(seed_material: &[u8]) -> Result<Self, FermataError> {
        let mut raw_oprf = prim::kdf_derive_key(CTX_SETUP_OPRF_SEED, seed_material);
        let oprf_seed = SecretBytes::from_vec(raw_oprf.to_vec());
        zeroize_slice(&mut raw_oprf);

        let mut raw_ake = prim::kdf_derive_key(CTX_SETUP_AKE_SK, seed_material);
        let server_ake_sk = SecretBytes::from_vec(raw_ake.to_vec());
        zeroize_slice(&mut raw_ake);

        Self::from_parts(oprf_seed, server_ake_sk)
    }

    /// Returns the server's static `X25519` AKE public key.
    pub const fn server_public_key(&self) -> &[u8; X25519_KEY_LEN] {
        &self.server_ake_pk
    }

    /// Returns the raw 32-byte `oprf_seed` (for sealed key-bundle persistence only).
    pub fn oprf_seed_bytes(&self) -> &[u8] {
        self.oprf_seed.as_slice()
    }

    /// Returns the raw 32-byte `X25519` server AKE secret key (for sealed key-bundle persistence).
    pub fn server_ake_sk_bytes(&self) -> &[u8] {
        self.server_ake_sk.as_slice()
    }

    /// Encodes this setup into canonical binary bytes for sealed key-bundle persistence.
    pub fn to_canonical_bytes(&self) -> Result<Vec<u8>, FermataError> {
        let mut enc = WireEncoder::with_capacity(96);
        enc.write_bytes(OPAQUE_WIRE_MAGIC)?;
        enc.write_u8(OPAQUE_WIRE_VERSION);
        enc.write_bytes(self.oprf_seed.as_slice())?;
        enc.write_bytes(self.server_ake_sk.as_slice())?;
        Ok(enc.finish())
    }

    /// Decodes an `OpaqueServerSetup` from canonical binary bytes.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, FermataError> {
        let mut dec = WireDecoder::new(bytes);
        if dec.read_bytes()? != OPAQUE_WIRE_MAGIC || dec.read_u8()? != OPAQUE_WIRE_VERSION {
            return Err(FermataError::InvalidKeyMaterial);
        }
        let oprf_seed = SecretBytes::from_vec(dec.read_bytes()?.to_vec());
        let server_ake_sk = SecretBytes::from_vec(dec.read_bytes()?.to_vec());
        dec.finish()?;
        Self::from_parts(oprf_seed, server_ake_sk)
    }

    /// Server-side Step 1 of OPAQUE registration: evaluates the blinded password element using a
    /// per-credential OPRF scalar derived from `(oprf_seed, credential_id)`.
    pub fn evaluate_registration(
        &self,
        request: &OpaqueRegistrationRequest,
        credential_id: &[u8],
    ) -> Result<OpaqueRegistrationResponse, FermataError> {
        let ku = prim::oprf_derive_key_scalar(self.oprf_seed.as_slice(), credential_id);
        let evaluated_element = prim::oprf_evaluate(ku.as_slice(), &request.blinded_element)?;
        Ok(OpaqueRegistrationResponse {
            evaluated_element,
            server_public_key: self.server_ake_pk,
        })
    }

    /// Server-side Step 1 of OPAQUE login (`KE1 -> KE2`): evaluates OPRF, masks the user's
    /// internal envelope, performs `3DH` mutual AKE, and returns `(KE2, pending_state)`.
    pub fn start_login(
        &self,
        ke1: &OpaqueLoginRequest,
        record: &OpaqueRegistrationRecord,
        credential_id: &[u8],
        argon2_params: Argon2Params,
    ) -> Result<(OpaqueLoginResponse, OpaqueServerLoginState), FermataError> {
        argon2_params.validate_bounds()?;
        let ku = prim::oprf_derive_key_scalar(self.oprf_seed.as_slice(), credential_id);
        let evaluated_element = prim::oprf_evaluate(ku.as_slice(), &ke1.blinded_element)?;
        // Same derivation the fake path uses in place of a stored record, discarded here so both
        // paths perform the same KDF and `X25519` work.
        drop(core::hint::black_box(
            self.fake_record_material(credential_id),
        ));

        let masking_nonce = prim::random_array::<32>()?;
        let masked_response = mask_credential_response(
            &record.masking_key,
            &masking_nonce,
            &self.server_ake_pk,
            &record.envelope_nonce,
            &record.envelope_auth_tag,
        );

        let server_nonce = prim::random_array::<32>()?;
        let (eph_secret, eph_public) = prim::x25519_keygen()?;

        let dh1 = prim::x25519_dh(eph_secret.as_slice(), &ke1.client_ephemeral_pk)?;
        let dh2 = prim::x25519_dh(self.server_ake_sk.as_slice(), &ke1.client_ephemeral_pk)?;
        let dh3 = prim::x25519_dh(eph_secret.as_slice(), &record.client_public_key)?;

        let preamble = build_preamble_hash(
            credential_id,
            ke1,
            &evaluated_element,
            &masking_nonce,
            &masked_response,
            &server_nonce,
            &eph_public,
            argon2_params,
        )?;
        let (mut km2, mut km3, session_key) = derive_3dh_keys(&dh1, &dh2, &dh3, &preamble);
        let server_mac = prim::keyed_hash(&km2, &preamble);
        let client_mac_input = hash_two(&preamble, &server_mac);
        let expected_client_mac = prim::keyed_hash(&km3, &client_mac_input);
        zeroize_slice(&mut km2);
        zeroize_slice(&mut km3);

        Ok((
            OpaqueLoginResponse {
                evaluated_element,
                masking_nonce,
                masked_response,
                server_nonce,
                server_ephemeral_pk: eph_public,
                server_mac,
                argon2_params,
            },
            OpaqueServerLoginState {
                expected_client_mac,
                session_key,
                is_fake: false,
            },
        ))
    }

    /// Server-side fake `KE2` for unknown or disabled accounts executing the same OPRF,
    /// credential masking, and 3DH computation path as [`Self::start_login`], so the response has
    /// the same wire structure and the same sequence and number of KDF, RNG, `X25519` and MAC
    /// operations. The stored record is replaced by a masking key and client public key derived
    /// from `(oprf_seed, fake_credential_id)` and an all-zero envelope nonce and tag (hidden by
    /// the mask). Memory access patterns and allocations are not matched, and callers must still
    /// equalise storage access and rate limiting around this call to avoid revealing whether a
    /// username exists or is disabled.
    pub fn start_fake_login(
        &self,
        ke1: &OpaqueLoginRequest,
        fake_credential_id: &[u8],
        argon2_params: Argon2Params,
    ) -> Result<(OpaqueLoginResponse, OpaqueServerLoginState), FermataError> {
        argon2_params.validate_bounds()?;
        let fake_ku = prim::oprf_derive_key_scalar(self.oprf_seed.as_slice(), fake_credential_id);
        let evaluated_element = prim::oprf_evaluate(fake_ku.as_slice(), &ke1.blinded_element)?;

        let (fake_masking_key, fake_client_public) =
            self.fake_record_material(fake_credential_id)?;

        let masking_nonce = prim::random_array::<32>()?;
        let masked_response = mask_credential_response(
            &fake_masking_key.0,
            &masking_nonce,
            &self.server_ake_pk,
            &[0u8; 32],
            &[0u8; HASH_LEN],
        );
        drop(fake_masking_key);

        let server_nonce = prim::random_array::<32>()?;
        let (eph_secret, server_eph_pk) = prim::x25519_keygen()?;

        // Execute the exact same 3DH + transcript + MAC work as `start_login` to eliminate timing
        // divergence between unknown/disabled and active accounts.
        let dh1 = prim::x25519_dh(eph_secret.as_slice(), &ke1.client_ephemeral_pk)?;
        let dh2 = prim::x25519_dh(self.server_ake_sk.as_slice(), &ke1.client_ephemeral_pk)?;
        let dh3 = prim::x25519_dh(eph_secret.as_slice(), &fake_client_public)?;
        let preamble = build_preamble_hash(
            fake_credential_id,
            ke1,
            &evaluated_element,
            &masking_nonce,
            &masked_response,
            &server_nonce,
            &server_eph_pk,
            argon2_params,
        )?;
        let (mut km2, mut km3, session_key) = derive_3dh_keys(&dh1, &dh2, &dh3, &preamble);
        let server_mac = prim::keyed_hash(&km2, &preamble);
        let client_mac_input = hash_two(&preamble, &server_mac);
        let expected_client_mac = prim::keyed_hash(&km3, &client_mac_input);
        zeroize_slice(&mut km2);
        zeroize_slice(&mut km3);

        Ok((
            OpaqueLoginResponse {
                evaluated_element,
                masking_nonce,
                masked_response,
                server_nonce,
                server_ephemeral_pk: server_eph_pk,
                server_mac,
                argon2_params,
            },
            OpaqueServerLoginState {
                expected_client_mac,
                session_key,
                is_fake: true,
            },
        ))
    }

    /// Derives the masking key and client public key that stand in for a stored registration
    /// record on the fake login path.
    fn fake_record_material(
        &self,
        credential_id: &[u8],
    ) -> Result<(prim::WipeOnDrop<32>, [u8; X25519_KEY_LEN]), FermataError> {
        let mut seed_input = Vec::with_capacity(self.oprf_seed.len() + credential_id.len());
        seed_input.extend_from_slice(self.oprf_seed.as_slice());
        seed_input.extend_from_slice(credential_id);
        let masking_key = prim::WipeOnDrop(prim::kdf_derive_key(CTX_FAKE_MASKING_KEY, &seed_input));
        let client_secret = prim::WipeOnDrop(prim::kdf_derive_key(CTX_FAKE_CLIENT_SK, &seed_input));
        zeroize_slice(&mut seed_input);
        let client_public = prim::x25519_public_from_secret(&client_secret.0)?;
        Ok((masking_key, client_public))
    }

    /// Authentically encrypts an [`OpaqueServerLoginState`] under a server-only key derived from
    /// `self.oprf_seed`, binding `challenge_id` via AEAD AAD.
    ///
    /// Hides `session_key`, `expected_client_mac`, and `is_fake` inside fixed-length ciphertext so
    /// database snapshots or observers can neither steal session keys, forge `KE3`, nor tell real
    /// vs. fake anti-enumeration challenges apart.
    pub fn seal_login_state(
        &self,
        challenge_id: &[u8; 16],
        state: &OpaqueServerLoginState,
    ) -> Result<Vec<u8>, FermataError> {
        let nonce = prim::random_array::<AEAD_NONCE_LEN>()?;
        let mut seal_key = prim::kdf_derive_key(CTX_LOGIN_STATE_SEAL, self.oprf_seed.as_slice());
        let aad = build_login_state_aad(challenge_id);
        let mut plain = state.to_plain_bytes();
        let ct = prim::aead_seal(&seal_key, &nonce, &aad, &plain);
        zeroize_slice(&mut seal_key);
        zeroize_slice(&mut plain);
        let ct = ct?;
        let mut out = Vec::with_capacity(AEAD_NONCE_LEN + ct.len());
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ct);
        Ok(out)
    }

    /// Decrypts and authenticates a sealed [`OpaqueServerLoginState`] bound to `challenge_id`.
    pub fn open_login_state(
        &self,
        challenge_id: &[u8; 16],
        sealed: &[u8],
    ) -> Result<OpaqueServerLoginState, FermataError> {
        if sealed.len() <= AEAD_NONCE_LEN {
            return Err(FermataError::HandshakeFailed);
        }
        let mut nonce = [0u8; AEAD_NONCE_LEN];
        nonce.copy_from_slice(&sealed[..AEAD_NONCE_LEN]);
        let ct = &sealed[AEAD_NONCE_LEN..];
        let mut seal_key = prim::kdf_derive_key(CTX_LOGIN_STATE_SEAL, self.oprf_seed.as_slice());
        let aad = build_login_state_aad(challenge_id);
        let opened = prim::aead_open(&seal_key, &nonce, &aad, ct);
        // Wipe before `?` so the key is cleared on the authentication-failure path too.
        zeroize_slice(&mut seal_key);
        let mut plain = opened.map_err(|_| FermataError::HandshakeFailed)?;
        let state = OpaqueServerLoginState::from_plain_bytes(&plain);
        zeroize_slice(&mut plain);
        state
    }
}

fn build_login_state_aad(challenge_id: &[u8; 16]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(LOGIN_STATE_AAD_DOMAIN.len() + 16);
    aad.extend_from_slice(LOGIN_STATE_AAD_DOMAIN);
    aad.extend_from_slice(challenge_id);
    aad
}

/// Client-to-server OPAQUE registration request carrying only the blinded password point.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpaqueRegistrationRequest {
    /// Compressed Ristretto255 point `r * H(password)`.
    pub blinded_element: [u8; 32],
}

/// Server-to-client OPAQUE registration response carrying the evaluated point & server AKE key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpaqueRegistrationResponse {
    /// Compressed Ristretto255 point `ku * blinded_element`.
    pub evaluated_element: [u8; 32],
    /// Server's static `X25519` AKE public key authenticated into the client's envelope MAC.
    pub server_public_key: [u8; X25519_KEY_LEN],
}

/// Persisted server-side OPAQUE user credential record (128 bytes canonical; zero offline-testable
/// verifier without `OpaqueServerSetup::oprf_seed`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpaqueRegistrationRecord {
    /// User's `X25519` AKE public key derived deterministically from `(randomized_pwd, nonce)`.
    pub client_public_key: [u8; X25519_KEY_LEN],
    /// Independent symmetric key used by the server to mask `KE2` credential responses.
    pub masking_key: [u8; 32],
    /// Random 32-byte internal envelope nonce.
    pub envelope_nonce: [u8; 32],
    /// Keyed `BLAKE3` envelope authentication tag binding `(nonce, server_pk, client_pk, cred_id)`.
    pub envelope_auth_tag: [u8; HASH_LEN],
}

impl OpaqueRegistrationRecord {
    /// Encodes this registration record into a canonical 128-byte binary representation.
    pub fn to_bytes(&self) -> [u8; 128] {
        let mut out = [0u8; 128];
        out[0..32].copy_from_slice(&self.client_public_key);
        out[32..64].copy_from_slice(&self.masking_key);
        out[64..96].copy_from_slice(&self.envelope_nonce);
        out[96..128].copy_from_slice(&self.envelope_auth_tag);
        out
    }

    /// Decodes a canonical 128-byte [`OpaqueRegistrationRecord`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, FermataError> {
        if bytes.len() != 128 {
            return Err(FermataError::InvalidKeyMaterial);
        }
        let mut client_public_key = [0u8; 32];
        let mut masking_key = [0u8; 32];
        let mut envelope_nonce = [0u8; 32];
        let mut envelope_auth_tag = [0u8; 32];
        client_public_key.copy_from_slice(&bytes[0..32]);
        masking_key.copy_from_slice(&bytes[32..64]);
        envelope_nonce.copy_from_slice(&bytes[64..96]);
        envelope_auth_tag.copy_from_slice(&bytes[96..128]);
        Ok(Self {
            client_public_key,
            masking_key,
            envelope_nonce,
            envelope_auth_tag,
        })
    }
}

/// Ephemeral client state held strictly in client RAM between registration start and finish.
pub struct OpaqueClientRegistration {
    password: SecretBytes,
    blind: SecretBytes,
}

impl OpaqueClientRegistration {
    /// Client Step 1 of OPAQUE registration: blinds `password` onto Ristretto255.
    pub fn start(password: &[u8]) -> Result<(Self, OpaqueRegistrationRequest), FermataError> {
        let (blind, blinded_element) = prim::oprf_blind(password)?;
        Ok((
            Self {
                password: SecretBytes::from_vec(password.to_vec()),
                blind,
            },
            OpaqueRegistrationRequest { blinded_element },
        ))
    }

    /// Client Step 2 of OPAQUE registration: enforces [`Argon2Params::MIN_PRODUCTION`], unblinds,
    /// stretches with `Argon2id`, derives the client-only `export_key` (for vault wrapping), and
    /// constructs the server's [`OpaqueRegistrationRecord`].
    ///
    /// For unit tests or explicitly constrained devices, use [`Self::finish_with_floor`].
    pub fn finish(
        self,
        response: &OpaqueRegistrationResponse,
        credential_id: &[u8],
        argon2_params: Argon2Params,
    ) -> Result<(OpaqueRegistrationRecord, SecretBytes), FermataError> {
        self.finish_with_floor(
            response,
            credential_id,
            argon2_params,
            Argon2Params::MIN_PRODUCTION,
        )
    }

    /// Client Step 2 of OPAQUE registration enforcing an explicit minimum [`Argon2Params`] floor.
    pub fn finish_with_floor(
        self,
        response: &OpaqueRegistrationResponse,
        credential_id: &[u8],
        argon2_params: Argon2Params,
        min_argon2_floor: Argon2Params,
    ) -> Result<(OpaqueRegistrationRecord, SecretBytes), FermataError> {
        argon2_params.meets_floor(min_argon2_floor)?;
        let randomized_pwd = finalize_oprf_and_stretch(
            self.password.as_slice(),
            self.blind.as_slice(),
            &response.evaluated_element,
            argon2_params,
        )?;

        let masking_key = prim::kdf_derive_key(CTX_MASKING_KEY, randomized_pwd.as_slice());
        let envelope_nonce = prim::random_array::<32>()?;
        let (mut auth_key, export_key, _client_sk, client_public_key) =
            derive_envelope_keys(randomized_pwd.as_slice(), &envelope_nonce)?;

        let envelope_auth_tag = compute_envelope_auth_tag(
            &auth_key,
            &envelope_nonce,
            &response.server_public_key,
            &client_public_key,
            credential_id,
        );
        zeroize_slice(&mut auth_key);

        Ok((
            OpaqueRegistrationRecord {
                client_public_key,
                masking_key,
                envelope_nonce,
                envelope_auth_tag,
            },
            export_key,
        ))
    }
}

/// Client-to-server OPAQUE `KE1` login message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpaqueLoginRequest {
    /// Compressed Ristretto255 blinded password element `r * H(password)`.
    pub blinded_element: [u8; 32],
    /// Fresh 32-byte client nonce mixed into the `3DH` transcript.
    pub client_nonce: [u8; 32],
    /// Fresh ephemeral `X25519` public key for `3DH`.
    pub client_ephemeral_pk: [u8; X25519_KEY_LEN],
}

/// Server-to-client OPAQUE `KE2` login response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpaqueLoginResponse {
    /// Compressed Ristretto255 OPRF evaluation `ku * blinded_element`.
    pub evaluated_element: [u8; 32],
    /// Fresh 32-byte nonce used to mask `masked_response`.
    pub masking_nonce: [u8; 32],
    /// Masked `(server_public_key || envelope_nonce || envelope_auth_tag)`.
    pub masked_response: [u8; OPAQUE_MASKED_RESPONSE_LEN],
    /// Fresh 32-byte server nonce mixed into the `3DH` transcript.
    pub server_nonce: [u8; 32],
    /// Fresh ephemeral `X25519` public key for `3DH`.
    pub server_ephemeral_pk: [u8; X25519_KEY_LEN],
    /// Server authentication MAC proving possession of `server_ake_sk` and matching `KE1`.
    pub server_mac: [u8; HASH_LEN],
    /// `Argon2id` parameters bound into `server_mac` (verified against client bounds/floor).
    pub argon2_params: Argon2Params,
}

/// Client-to-server OPAQUE `KE3` final authentication proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpaqueLoginFinish {
    /// Client `3DH` authentication MAC proving knowledge of the password & `client_ake_sk`.
    pub client_mac: [u8; HASH_LEN],
}

/// Short-lived server state held between `KE2` and `KE3`.
///
/// Must NEVER be persisted in plaintext; use [`OpaqueServerSetup::seal_login_state`] and
/// [`OpaqueServerSetup::open_login_state`] when persisting across processes or in SQLite.
pub struct OpaqueServerLoginState {
    expected_client_mac: [u8; HASH_LEN],
    session_key: SecretBytes,
    is_fake: bool,
}

impl fmt::Debug for OpaqueServerLoginState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OpaqueServerLoginState([REDACTED])")
    }
}

impl Drop for OpaqueServerLoginState {
    fn drop(&mut self) {
        zeroize_slice(&mut self.expected_client_mac);
    }
}

impl Clone for OpaqueServerLoginState {
    fn clone(&self) -> Self {
        Self {
            expected_client_mac: self.expected_client_mac,
            session_key: SecretBytes::from_vec(self.session_key.as_slice().to_vec()),
            is_fake: self.is_fake,
        }
    }
}

impl OpaqueServerLoginState {
    /// Verifies the client's `KE3` authentication MAC in constant time and returns the mutually
    /// authenticated 32-byte `3DH` `session_key` (always fails for fake anti-enumeration states).
    pub fn finish(self, ke3: &OpaqueLoginFinish) -> Result<SecretBytes, FermataError> {
        let mac_ok = ct_eq(&self.expected_client_mac, &ke3.client_mac);
        if self.is_fake || !mac_ok {
            return Err(FermataError::HandshakeFailed);
        }
        Ok(SecretBytes::from_vec(self.session_key.as_slice().to_vec()))
    }

    fn to_plain_bytes(&self) -> [u8; 65] {
        let mut out = [0u8; 65];
        out[0] = u8::from(self.is_fake);
        out[1..33].copy_from_slice(&self.expected_client_mac);
        out[33..65].copy_from_slice(self.session_key.as_slice());
        out
    }

    fn from_plain_bytes(bytes: &[u8]) -> Result<Self, FermataError> {
        if bytes.len() != 65 || bytes[0] > 1 {
            return Err(FermataError::HandshakeFailed);
        }
        let mut expected_client_mac = [0u8; 32];
        expected_client_mac.copy_from_slice(&bytes[1..33]);
        let session_key = SecretBytes::from_vec(bytes[33..65].to_vec());
        Ok(Self {
            expected_client_mac,
            session_key,
            is_fake: bytes[0] == 1,
        })
    }
}

/// Ephemeral client state held strictly in client RAM between `KE1` and `KE3`.
pub struct OpaqueClientLogin {
    password: SecretBytes,
    blind: SecretBytes,
    client_ephemeral_sk: SecretBytes,
    ke1: OpaqueLoginRequest,
}

impl OpaqueClientLogin {
    /// Client Step 1 of OPAQUE login: generates `KE1` (`blinded_element`, `client_nonce`,
    /// ephemeral `X25519` keypair).
    pub fn start(password: &[u8]) -> Result<(Self, OpaqueLoginRequest), FermataError> {
        let (blind, blinded_element) = prim::oprf_blind(password)?;
        let client_nonce = prim::random_array::<32>()?;
        let (eph_secret, eph_public) = prim::x25519_keygen()?;
        let ke1 = OpaqueLoginRequest {
            blinded_element,
            client_nonce,
            client_ephemeral_pk: eph_public,
        };
        Ok((
            Self {
                password: SecretBytes::from_vec(password.to_vec()),
                blind,
                client_ephemeral_sk: eph_secret,
                ke1,
            },
            ke1,
        ))
    }

    /// Client Step 2 of OPAQUE login (`KE2 -> KE3`): enforces [`Argon2Params::MIN_PRODUCTION`],
    /// unblinds, verifies the internal envelope and `server_mac`, and returns
    /// `(KE3, export_key, session_key)`.
    ///
    /// For unit tests or explicitly constrained devices, use [`Self::finish_with_floor`].
    pub fn finish(
        self,
        ke2: &OpaqueLoginResponse,
        credential_id: &[u8],
    ) -> Result<(OpaqueLoginFinish, SecretBytes, SecretBytes), FermataError> {
        self.finish_with_floor(ke2, credential_id, Argon2Params::MIN_PRODUCTION)
    }

    /// Client Step 2 of OPAQUE login (`KE2 -> KE3`) enforcing an explicit minimum [`Argon2Params`]
    /// floor before stretching the password.
    pub fn finish_with_floor(
        self,
        ke2: &OpaqueLoginResponse,
        credential_id: &[u8],
        min_argon2_floor: Argon2Params,
    ) -> Result<(OpaqueLoginFinish, SecretBytes, SecretBytes), FermataError> {
        ke2.argon2_params.meets_floor(min_argon2_floor)?;

        let randomized_pwd = finalize_oprf_and_stretch(
            self.password.as_slice(),
            self.blind.as_slice(),
            &ke2.evaluated_element,
            ke2.argon2_params,
        )?;

        let mut masking_key = prim::kdf_derive_key(CTX_MASKING_KEY, randomized_pwd.as_slice());
        let (server_pk, envelope_nonce, envelope_auth_tag) =
            unmask_credential_response(&masking_key, &ke2.masking_nonce, &ke2.masked_response);
        zeroize_slice(&mut masking_key);

        let (mut auth_key, export_key, client_secret, client_public) =
            derive_envelope_keys(randomized_pwd.as_slice(), &envelope_nonce)?;
        let expected_tag = compute_envelope_auth_tag(
            &auth_key,
            &envelope_nonce,
            &server_pk,
            &client_public,
            credential_id,
        );
        zeroize_slice(&mut auth_key);
        if !ct_eq(&expected_tag, &envelope_auth_tag) {
            return Err(FermataError::HandshakeFailed);
        }

        let dh1 = prim::x25519_dh(
            self.client_ephemeral_sk.as_slice(),
            &ke2.server_ephemeral_pk,
        )?;
        let dh2 = prim::x25519_dh(self.client_ephemeral_sk.as_slice(), &server_pk)?;
        let dh3 = prim::x25519_dh(client_secret.as_slice(), &ke2.server_ephemeral_pk)?;

        let preamble = build_preamble_hash(
            credential_id,
            &self.ke1,
            &ke2.evaluated_element,
            &ke2.masking_nonce,
            &ke2.masked_response,
            &ke2.server_nonce,
            &ke2.server_ephemeral_pk,
            ke2.argon2_params,
        )?;
        let (mut km2, mut km3, session_key) = derive_3dh_keys(&dh1, &dh2, &dh3, &preamble);
        let expected_server_mac = prim::keyed_hash(&km2, &preamble);
        // Both MACs are computed before the check so `km2`/`km3` are wiped on every path.
        let client_mac_input = hash_two(&preamble, &ke2.server_mac);
        let client_mac = prim::keyed_hash(&km3, &client_mac_input);
        zeroize_slice(&mut km2);
        zeroize_slice(&mut km3);
        if !ct_eq(&expected_server_mac, &ke2.server_mac) {
            return Err(FermataError::HandshakeFailed);
        }
        Ok((OpaqueLoginFinish { client_mac }, export_key, session_key))
    }
}

fn finalize_oprf_and_stretch(
    password: &[u8],
    blind: &[u8],
    evaluated_element: &[u8; 32],
    argon2_params: Argon2Params,
) -> Result<SecretBytes, FermataError> {
    let pw_len = u32::try_from(password.len()).map_err(|_| FermataError::PasswordKdfFailed)?;
    let unblinded = prim::WipeOnDrop(prim::oprf_unblind(blind, evaluated_element)?);
    let mut fin_buf = Vec::with_capacity(password.len() + 36);
    fin_buf.extend_from_slice(&pw_len.to_be_bytes());
    fin_buf.extend_from_slice(password);
    fin_buf.extend_from_slice(&unblinded.0);
    let oprf_output = prim::WipeOnDrop(prim::kdf_derive_key(CTX_OPRF_FINALIZE, &fin_buf));
    zeroize_slice(&mut fin_buf);
    drop(unblinded);

    let salt_full = prim::kdf_derive_key(CTX_MHF_SALT, &oprf_output.0);
    let mut salt = [0u8; 16];
    salt.copy_from_slice(&salt_full[..16]);

    let stretched = prim::pwhash_argon2id(&oprf_output.0, &salt, argon2_params)?;

    let mut combined = Vec::with_capacity(SYMMETRIC_KEY_LEN * 2);
    combined.extend_from_slice(&oprf_output.0);
    combined.extend_from_slice(stretched.as_slice());
    let mut raw_rp = prim::kdf_derive_key(CTX_RANDOMIZED_PWD, &combined);
    drop(oprf_output);
    zeroize_slice(&mut combined);
    let randomized_pwd = SecretBytes::from_vec(raw_rp.to_vec());
    zeroize_slice(&mut raw_rp);
    Ok(randomized_pwd)
}

fn derive_envelope_keys(
    randomized_pwd: &[u8],
    envelope_nonce: &[u8; 32],
) -> Result<([u8; 32], SecretBytes, SecretBytes, [u8; X25519_KEY_LEN]), FermataError> {
    let mut mat = Vec::with_capacity(randomized_pwd.len() + 32);
    mat.extend_from_slice(randomized_pwd);
    mat.extend_from_slice(envelope_nonce);

    // The fallible public-key derivation runs before `auth_key` exists, so an error cannot leave
    // that key unwiped.
    let mut raw_sk = prim::kdf_derive_key(CTX_CLIENT_AKE_SK, &mat);
    let client_secret = SecretBytes::from_vec(raw_sk.to_vec());
    zeroize_slice(&mut raw_sk);
    let client_public = match prim::x25519_public_from_secret(client_secret.as_slice()) {
        Ok(pk) => pk,
        Err(e) => {
            zeroize_slice(&mut mat);
            return Err(e);
        }
    };

    let auth_key = prim::kdf_derive_key(CTX_AUTH_KEY, &mat);
    let mut raw_export = prim::kdf_derive_key(CTX_EXPORT_KEY, &mat);
    let export_key = SecretBytes::from_vec(raw_export.to_vec());
    zeroize_slice(&mut raw_export);
    zeroize_slice(&mut mat);

    Ok((auth_key, export_key, client_secret, client_public))
}

fn compute_envelope_auth_tag(
    auth_key: &[u8; 32],
    envelope_nonce: &[u8; 32],
    server_pk: &[u8; X25519_KEY_LEN],
    client_pk: &[u8; X25519_KEY_LEN],
    credential_id: &[u8],
) -> [u8; HASH_LEN] {
    let mut msg = Vec::with_capacity(CTX_ENVELOPE_MAC_DOMAIN.len() + 96 + credential_id.len());
    msg.extend_from_slice(CTX_ENVELOPE_MAC_DOMAIN);
    msg.extend_from_slice(envelope_nonce);
    msg.extend_from_slice(server_pk);
    msg.extend_from_slice(client_pk);
    msg.extend_from_slice(credential_id);
    prim::keyed_hash(auth_key, &msg)
}

fn expand_mask_pad(
    masking_key: &[u8; 32],
    masking_nonce: &[u8; 32],
) -> [u8; OPAQUE_MASKED_RESPONSE_LEN] {
    let mut input = [0u8; 64];
    input[0..32].copy_from_slice(masking_key);
    input[32..64].copy_from_slice(masking_nonce);
    let mut pad = [0u8; OPAQUE_MASKED_RESPONSE_LEN];
    prim::kdf_expand_xof(CTX_CREDENTIAL_MASK, &input, &mut pad);
    zeroize_slice(&mut input);
    pad
}

fn mask_credential_response(
    masking_key: &[u8; 32],
    masking_nonce: &[u8; 32],
    server_pk: &[u8; 32],
    envelope_nonce: &[u8; 32],
    envelope_auth_tag: &[u8; 32],
) -> [u8; OPAQUE_MASKED_RESPONSE_LEN] {
    let mut pad = expand_mask_pad(masking_key, masking_nonce);
    let mut out = [0u8; OPAQUE_MASKED_RESPONSE_LEN];
    out[0..32].copy_from_slice(server_pk);
    out[32..64].copy_from_slice(envelope_nonce);
    out[64..96].copy_from_slice(envelope_auth_tag);
    for (o, p) in out.iter_mut().zip(pad.iter()) {
        *o ^= *p;
    }
    zeroize_slice(&mut pad);
    out
}

fn unmask_credential_response(
    masking_key: &[u8; 32],
    masking_nonce: &[u8; 32],
    masked: &[u8; OPAQUE_MASKED_RESPONSE_LEN],
) -> ([u8; 32], [u8; 32], [u8; 32]) {
    let mut pad = expand_mask_pad(masking_key, masking_nonce);
    let mut plain = *masked;
    for (b, p) in plain.iter_mut().zip(pad.iter()) {
        *b ^= *p;
    }
    zeroize_slice(&mut pad);
    let mut server_pk = [0u8; 32];
    let mut envelope_nonce = [0u8; 32];
    let mut envelope_auth_tag = [0u8; 32];
    server_pk.copy_from_slice(&plain[0..32]);
    envelope_nonce.copy_from_slice(&plain[32..64]);
    envelope_auth_tag.copy_from_slice(&plain[64..96]);
    zeroize_slice(&mut plain);
    (server_pk, envelope_nonce, envelope_auth_tag)
}

#[allow(clippy::too_many_arguments)]
fn build_preamble_hash(
    credential_id: &[u8],
    ke1: &OpaqueLoginRequest,
    evaluated_element: &[u8; 32],
    masking_nonce: &[u8; 32],
    masked_response: &[u8; OPAQUE_MASKED_RESPONSE_LEN],
    server_nonce: &[u8; 32],
    server_ephemeral_pk: &[u8; X25519_KEY_LEN],
    argon2_params: Argon2Params,
) -> Result<[u8; HASH_LEN], FermataError> {
    let mut enc = WireEncoder::with_capacity(416 + credential_id.len());
    enc.write_bytes(CTX_PREAMBLE_DOMAIN)?;
    enc.write_bytes(OPAQUE_APP_CONTEXT)?;
    enc.write_bytes(credential_id)?;
    enc.write_bytes(&ke1.blinded_element)?;
    enc.write_bytes(&ke1.client_nonce)?;
    enc.write_bytes(&ke1.client_ephemeral_pk)?;
    enc.write_bytes(evaluated_element)?;
    enc.write_bytes(masking_nonce)?;
    enc.write_bytes(masked_response)?;
    enc.write_bytes(server_nonce)?;
    enc.write_bytes(server_ephemeral_pk)?;
    enc.write_u32(argon2_params.memory_kib);
    enc.write_u32(argon2_params.iterations);
    enc.write_u32(argon2_params.lanes);
    Ok(prim::hash(&enc.finish()))
}

fn derive_3dh_keys(
    dh1: &SecretBytes,
    dh2: &SecretBytes,
    dh3: &SecretBytes,
    preamble: &[u8; HASH_LEN],
) -> ([u8; 32], [u8; 32], SecretBytes) {
    let mut ikm = Vec::with_capacity(dh1.len() + dh2.len() + dh3.len() + HASH_LEN);
    ikm.extend_from_slice(dh1.as_slice());
    ikm.extend_from_slice(dh2.as_slice());
    ikm.extend_from_slice(dh3.as_slice());
    ikm.extend_from_slice(preamble);

    let km2 = prim::kdf_derive_key(CTX_AKE_KM2, &ikm);
    let km3 = prim::kdf_derive_key(CTX_AKE_KM3, &ikm);
    let mut raw_sess = prim::kdf_derive_key(CTX_AKE_SESSION_KEY, &ikm);
    let session_key = SecretBytes::from_vec(raw_sess.to_vec());
    zeroize_slice(&mut raw_sess);
    zeroize_slice(&mut ikm);
    (km2, km3, session_key)
}

fn hash_two(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut buf = [0u8; 64];
    buf[0..32].copy_from_slice(a);
    buf[32..64].copy_from_slice(b);
    prim::hash(&buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[allow(clippy::too_many_lines)]
    #[test]
    fn opaque_registration_login_wrong_pw_tamper_fake_ke2_and_offline_resistance()
    -> Result<(), FermataError> {
        let server = OpaqueServerSetup::generate()?;
        let cred_id = b"opus:octave:user-alice";
        let password = b"Correct!Horse99#Battery";
        let params = Argon2Params::TEST_FAST;

        // 1. Registration (default finish enforces MIN_PRODUCTION; TEST_FAST requires explicit floor)
        let (reg_reject, reg_req_reject) = OpaqueClientRegistration::start(password)?;
        let reg_resp_reject = server.evaluate_registration(&reg_req_reject, cred_id)?;
        assert_eq!(
            reg_reject.finish(&reg_resp_reject, cred_id, params).err(),
            Some(FermataError::PasswordKdfFailed)
        );

        let (reg_client, reg_req) = OpaqueClientRegistration::start(password)?;
        let reg_resp = server.evaluate_registration(&reg_req, cred_id)?;
        let (record, reg_export_key) =
            reg_client.finish_with_floor(&reg_resp, cred_id, params, params)?;

        let encoded = record.to_bytes();
        assert_eq!(OpaqueRegistrationRecord::from_bytes(&encoded)?, record);

        // 2. Valid 3DH Login -> recovers identical export_key AND mutual 3DH session_key, and
        //    sealed server state hides session_key/expected_mac/is_fake + redacts Debug!
        let (login_client, ke1) = OpaqueClientLogin::start(password)?;
        let (ke2, srv_state) = server.start_login(&ke1, &record, cred_id, params)?;
        assert_eq!(
            format!("{srv_state:?}"),
            "OpaqueServerLoginState([REDACTED])"
        );

        let chal_id = [0x12u8; 16];
        let sealed_state = server.seal_login_state(&chal_id, &srv_state)?;
        // Swapped challenge_id AAD fails closed!
        assert!(
            server
                .open_login_state(&[0x99u8; 16], &sealed_state)
                .is_err()
        );
        let state_roundtrip = server.open_login_state(&chal_id, &sealed_state)?;

        let (ke3, login_export_key, client_sess_key) =
            login_client.finish_with_floor(&ke2, cred_id, params)?;
        assert!(ct_eq(
            reg_export_key.as_slice(),
            login_export_key.as_slice()
        ));
        let server_sess_key = state_roundtrip.finish(&ke3)?;
        assert!(ct_eq(
            client_sess_key.as_slice(),
            server_sess_key.as_slice()
        ));
        // Sealed bytes must NEVER contain plaintext session_key!
        assert!(
            !sealed_state
                .windows(32)
                .any(|w| w == client_sess_key.as_slice())
        );

        // 3. Wrong password fails immediately on client envelope check!
        let (bad_client, bad_ke1) = OpaqueClientLogin::start(b"Wrong!Password99#Nope")?;
        let (bad_ke2, bad_srv_state) = server.start_login(&bad_ke1, &record, cred_id, params)?;
        assert_eq!(
            bad_client
                .finish_with_floor(&bad_ke2, cred_id, params)
                .err(),
            Some(FermataError::HandshakeFailed)
        );
        // Even a forged KE3 fails on server finish!
        assert_eq!(
            bad_srv_state.finish(&OpaqueLoginFinish {
                client_mac: [0x55; 32]
            }),
            Err(FermataError::HandshakeFailed)
        );

        // 4. Tampering with argon2_params or server_mac in KE2 fails closed!
        let (t_client, t_ke1) = OpaqueClientLogin::start(password)?;
        let (mut t_ke2, _) = server.start_login(&t_ke1, &record, cred_id, params)?;
        t_ke2.server_mac[0] ^= 0x01;
        assert_eq!(
            t_client.finish_with_floor(&t_ke2, cred_id, params).err(),
            Some(FermataError::HandshakeFailed)
        );

        // 5. Default `finish()` enforces MIN_PRODUCTION floor and rejects TEST_FAST challenge!
        let (floor_client, floor_req) = OpaqueClientLogin::start(password)?;
        let (floor_resp, _) = server.start_login(&floor_req, &record, cred_id, params)?;
        assert_eq!(
            floor_client.finish(&floor_resp, cred_id).err(),
            Some(FermataError::PasswordKdfFailed)
        );

        // 6. Fake KE2 (unknown/disabled user) fails uniformly on both client and server!
        let (fake_client, fake_req) = OpaqueClientLogin::start(password)?;
        let (fake_resp, fake_srv_state) =
            server.start_fake_login(&fake_req, b"fake-cred-id", params)?;
        let sealed_fake = server.seal_login_state(&chal_id, &fake_srv_state)?;
        assert_eq!(sealed_fake.len(), sealed_state.len());
        assert_eq!(
            fake_client
                .finish_with_floor(&fake_resp, b"fake-cred-id", params)
                .err(),
            Some(FermataError::HandshakeFailed)
        );
        assert_eq!(
            fake_srv_state.finish(&OpaqueLoginFinish {
                client_mac: [0x11; 32]
            }),
            Err(FermataError::HandshakeFailed)
        );

        // 7. Offline DB dump resistance: an attacker with a different oprf_seed (no server secret)
        //    produces completely unrelated record keys even when guessing the EXACT right password!
        let attacker_server = OpaqueServerSetup::generate()?;
        let (att_client, att_req) = OpaqueClientRegistration::start(password)?;
        let att_resp = attacker_server.evaluate_registration(&att_req, cred_id)?;
        let (att_record, _) = att_client.finish_with_floor(&att_resp, cred_id, params, params)?;
        assert_ne!(att_record.masking_key, record.masking_key);
        assert_ne!(att_record.client_public_key, record.client_public_key);

        // 8. Setup serialization roundtrip & invalid/identity Ristretto255 & X25519 point rejection
        let setup_bytes = server.to_canonical_bytes()?;
        let restored = OpaqueServerSetup::from_canonical_bytes(&setup_bytes)?;
        assert_eq!(restored.server_public_key(), server.server_public_key());

        // Identity Ristretto255 point (all zeros) MUST fail closed during registration & login.
        assert!(
            server
                .evaluate_registration(
                    &OpaqueRegistrationRequest {
                        blinded_element: [0u8; 32],
                    },
                    cred_id
                )
                .is_err()
        );
        assert!(
            server
                .start_login(
                    &OpaqueLoginRequest {
                        blinded_element: [0xff; 32],
                        client_nonce: [1u8; 32],
                        client_ephemeral_pk: [2u8; 32],
                    },
                    &record,
                    cred_id,
                    params,
                )
                .is_err()
        );
        // Low-order all-zero X25519 client ephemeral key MUST fail closed in both real and fake paths!
        let (_c_low, mut ke1_low) = OpaqueClientLogin::start(password)?;
        ke1_low.client_ephemeral_pk = [0u8; 32];
        assert!(
            server
                .start_login(&ke1_low, &record, cred_id, params)
                .is_err()
        );
        assert!(
            server
                .start_fake_login(&ke1_low, b"fake-cred", params)
                .is_err()
        );
        Ok(())
    }
}
