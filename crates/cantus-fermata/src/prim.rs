//! Isolated Layer 0 cryptographic primitive boundary.
//!
//! No module outside `cantus_fermata::prim` imports external cryptography crates.
//! Swapping or auditing Layer 0 primitives only requires modifying this module.

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use curve25519_dalek::ristretto::{CompressedRistretto, RistrettoPoint};
use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::traits::IsIdentity;
use ed25519_compact::x25519;
use ml_kem::array::Array;
use ml_kem::kem::{Decapsulate, KeyExport};
use ml_kem::{B32, DecapsulationKey, EncapsulationKey, MlKem768, Seed as MlKemSeed};

use cantus_tonic::SecretBytes;
use cantus_tonic::secret::zeroize_slice;

use crate::error::FermataError;

/// Length in bytes of a symmetric AEAD key (`XChaCha20-Poly1305`).
pub const SYMMETRIC_KEY_LEN: usize = 32;
/// Length in bytes of an `XChaCha20-Poly1305` nonce.
pub const AEAD_NONCE_LEN: usize = 24;
/// Length in bytes of a `BLAKE3` digest.
pub const HASH_LEN: usize = 32;
/// Length in bytes of an `Ed25519` public key or seed.
pub const ED25519_KEY_LEN: usize = 32;
/// Length in bytes of an `Ed25519` signature.
pub const ED25519_SIG_LEN: usize = 64;
/// Length in bytes of an `X25519` public or secret key.
pub const X25519_KEY_LEN: usize = 32;
/// Length in bytes of a FIPS 203 `ML-KEM-768` private seed.
pub const MLKEM768_SEED_LEN: usize = 64;
/// Length in bytes of a FIPS 203 `ML-KEM-768` encapsulation (public) key.
pub const MLKEM768_EK_LEN: usize = 1184;
/// Length in bytes of a FIPS 203 `ML-KEM-768` ciphertext.
pub const MLKEM768_CT_LEN: usize = 1088;

const HYBRID_KEM_CONTEXT: &str = "cantus.fermata.v1.hybrid-kem.x25519-mlkem768-blake3";

/// Fixed-size key buffer wiped with volatile writes when dropped, so early `?` returns and
/// unwinding cannot leave key bytes behind on the stack.
pub(crate) struct WipeOnDrop<const N: usize>(pub(crate) [u8; N]);

impl<const N: usize> Drop for WipeOnDrop<N> {
    fn drop(&mut self) {
        zeroize_slice(&mut self.0);
    }
}

/// Tunable parameters for `Argon2id` password key derivation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Argon2Params {
    /// Memory cost in KiB (e.g., `65_536` = 64 MiB).
    pub memory_kib: u32,
    /// Number of iterations (time cost).
    pub iterations: u32,
    /// Degree of parallelism (lanes).
    pub lanes: u32,
}

impl Argon2Params {
    /// Hardened interactive default (64 MiB memory, 3 iterations, 1 lane).
    pub const INTERACTIVE: Self = Self {
        memory_kib: 65_536,
        iterations: 3,
        lanes: 1,
    };

    /// Minimum production floor: 19 MiB (`19_456` KiB) memory, 2 iterations, 1 lane — the OWASP
    /// minimum recommended `Argon2id` configuration.
    pub const MIN_PRODUCTION: Self = Self {
        memory_kib: 19_456,
        iterations: 2,
        lanes: 1,
    };

    /// Absolute safety floor enforced by [`pwhash_argon2id`] (1 MiB memory).
    pub const MIN_SAFE_MEMORY_KIB: u32 = 1_024;
    /// Absolute safety ceiling enforced by [`pwhash_argon2id`] (512 MiB memory) to block OOM `DoS`.
    pub const MAX_SAFE_MEMORY_KIB: u32 = 524_288;
    /// Maximum permitted iteration count to block CPU-exhaustion `DoS` from untrusted servers/blobs.
    pub const MAX_SAFE_ITERATIONS: u32 = 32;
    /// Maximum permitted parallelism lanes.
    pub const MAX_SAFE_LANES: u32 = 16;

    /// Validates that these parameters lie within safe anti-downgrade and anti-DoS bounds.
    pub const fn validate_bounds(self) -> Result<(), FermataError> {
        if self.memory_kib < Self::MIN_SAFE_MEMORY_KIB
            || self.memory_kib > Self::MAX_SAFE_MEMORY_KIB
            || self.iterations == 0
            || self.iterations > Self::MAX_SAFE_ITERATIONS
            || self.lanes == 0
            || self.lanes > Self::MAX_SAFE_LANES
        {
            return Err(FermataError::PasswordKdfFailed);
        }
        Ok(())
    }

    /// Validates that these parameters are both within safe bounds and meet or exceed `min_floor`.
    pub fn meets_floor(self, min_floor: Self) -> Result<(), FermataError> {
        self.validate_bounds()?;
        if self.memory_kib < min_floor.memory_kib
            || self.iterations < min_floor.iterations
            || self.lanes < min_floor.lanes
        {
            return Err(FermataError::PasswordKdfFailed);
        }
        Ok(())
    }

    /// Lightweight preset strictly for fast unit tests.
    #[cfg(test)]
    pub const TEST_FAST: Self = Self {
        memory_kib: 1_024,
        iterations: 1,
        lanes: 1,
    };
}

/// Fills `dest` with cryptographically secure random bytes from the OS CSPRNG.
pub fn random_bytes(dest: &mut [u8]) -> Result<(), FermataError> {
    getrandom::fill(dest).map_err(|_| FermataError::RngFailed)
}

/// Generates a random fixed-size byte array from the OS CSPRNG.
pub fn random_array<const N: usize>() -> Result<[u8; N], FermataError> {
    let mut buf = [0u8; N];
    random_bytes(&mut buf)?;
    Ok(buf)
}

/// Computes a 32-byte `BLAKE3` cryptographic hash.
pub fn hash(data: &[u8]) -> [u8; HASH_LEN] {
    *blake3::hash(data).as_bytes()
}

/// Computes a 32-byte keyed `BLAKE3` MAC.
pub fn keyed_hash(key: &[u8; HASH_LEN], data: &[u8]) -> [u8; HASH_LEN] {
    *blake3::keyed_hash(key, data).as_bytes()
}

/// Derives a domain-separated 32-byte subkey using `BLAKE3` `derive_key`.
pub fn kdf_derive_key(context: &str, key_material: &[u8]) -> [u8; SYMMETRIC_KEY_LEN] {
    blake3::derive_key(context, key_material)
}

/// Expands arbitrary-length domain-separated key material via `BLAKE3` XOF.
pub fn kdf_expand_xof(context: &str, key_material: &[u8], out: &mut [u8]) {
    let mut hasher = blake3::Hasher::new_derive_key(context);
    hasher.update(key_material);
    hasher.finalize_xof().fill(out);
}

/// Encrypts and authenticates `plaintext` under `XChaCha20-Poly1305` with associated data `aad`.
pub fn aead_seal(
    key: &[u8; SYMMETRIC_KEY_LEN],
    nonce: &[u8; AEAD_NONCE_LEN],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, FermataError> {
    let cipher = XChaCha20Poly1305::new(key.into());
    let xnonce = XNonce::from(*nonce);
    cipher
        .encrypt(
            &xnonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| FermataError::DecryptionFailed)
}

/// Decrypts and verifies `ciphertext` under `XChaCha20-Poly1305` with associated data `aad`.
pub fn aead_open(
    key: &[u8; SYMMETRIC_KEY_LEN],
    nonce: &[u8; AEAD_NONCE_LEN],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, FermataError> {
    let cipher = XChaCha20Poly1305::new(key.into());
    let xnonce = XNonce::from(*nonce);
    cipher
        .decrypt(
            &xnonce,
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| FermataError::DecryptionFailed)
}

/// Derives a 32-byte secret key from a password and 16-byte salt using `Argon2id` v19.
pub fn pwhash_argon2id(
    password: &[u8],
    salt: &[u8; 16],
    params: Argon2Params,
) -> Result<SecretBytes, FermataError> {
    params.validate_bounds()?;
    let argon_params = Params::new(
        params.memory_kib,
        params.iterations,
        params.lanes,
        Some(SYMMETRIC_KEY_LEN),
    )
    .map_err(|_| FermataError::PasswordKdfFailed)?;

    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params);
    let mut out = SecretBytes::zeroed(SYMMETRIC_KEY_LEN);
    argon2
        .hash_password_into(password, salt, out.as_mut_slice())
        .map_err(|_| FermataError::PasswordKdfFailed)?;
    Ok(out)
}

/// Generates a new `Ed25519` 32-byte seed and corresponding 32-byte public verifying key.
pub fn ed25519_keygen() -> Result<(SecretBytes, [u8; ED25519_KEY_LEN]), FermataError> {
    let mut raw_seed = random_array::<ED25519_KEY_LEN>()?;
    let kp = ed25519_compact::KeyPair::from_seed(ed25519_compact::Seed::new(raw_seed));
    let pk = *kp.pk;
    let seed = SecretBytes::from_vec(raw_seed.to_vec());
    zeroize_slice(&mut raw_seed);
    Ok((seed, pk))
}

/// Derives the `Ed25519` public key from a 32-byte seed.
pub fn ed25519_public_from_seed(seed: &[u8]) -> Result<[u8; ED25519_KEY_LEN], FermataError> {
    let seed_arr = WipeOnDrop::<ED25519_KEY_LEN>(
        seed.try_into()
            .map_err(|_| FermataError::InvalidKeyMaterial)?,
    );
    let kp = ed25519_compact::KeyPair::from_seed(ed25519_compact::Seed::new(seed_arr.0));
    Ok(*kp.pk)
}

/// Produces a deterministic `Ed25519` signature over `message`.
pub fn ed25519_sign(seed: &[u8], message: &[u8]) -> Result<[u8; ED25519_SIG_LEN], FermataError> {
    let seed_arr = WipeOnDrop::<ED25519_KEY_LEN>(
        seed.try_into()
            .map_err(|_| FermataError::InvalidKeyMaterial)?,
    );
    let kp = ed25519_compact::KeyPair::from_seed(ed25519_compact::Seed::new(seed_arr.0));
    let sig = kp.sk.sign(message, None);
    Ok(*sig)
}

/// Verifies an `Ed25519` signature over `message`.
pub fn ed25519_verify(
    public_key: &[u8; ED25519_KEY_LEN],
    message: &[u8],
    signature: &[u8; ED25519_SIG_LEN],
) -> Result<(), FermataError> {
    let pk = ed25519_compact::PublicKey::new(*public_key);
    let sig = ed25519_compact::Signature::new(*signature);
    pk.verify(message, &sig)
        .map_err(|_| FermataError::SignatureInvalid)
}

/// Generates a new `X25519` secret key and public key pair.
pub fn x25519_keygen() -> Result<(SecretBytes, [u8; X25519_KEY_LEN]), FermataError> {
    let mut raw_sk = random_array::<X25519_KEY_LEN>()?;
    let sk = x25519::SecretKey::new(raw_sk);
    let pk = sk
        .recover_public_key()
        .map_err(|_| FermataError::InvalidKeyMaterial)?;
    let secret = SecretBytes::from_vec(raw_sk.to_vec());
    zeroize_slice(&mut raw_sk);
    Ok((secret, *pk))
}

/// Derives the `X25519` public key corresponding to a 32-byte secret key.
pub fn x25519_public_from_secret(secret: &[u8]) -> Result<[u8; X25519_KEY_LEN], FermataError> {
    let mut raw_sk: [u8; X25519_KEY_LEN] = secret
        .try_into()
        .map_err(|_| FermataError::InvalidKeyMaterial)?;
    let sk = x25519::SecretKey::new(raw_sk);
    zeroize_slice(&mut raw_sk);
    let pk = sk
        .recover_public_key()
        .map_err(|_| FermataError::InvalidKeyMaterial)?;
    Ok(*pk)
}

/// Computes an `X25519` Diffie-Hellman shared secret, rejecting low-order public keys.
pub fn x25519_dh(
    secret: &[u8],
    peer_public: &[u8; X25519_KEY_LEN],
) -> Result<SecretBytes, FermataError> {
    let peer_pk =
        x25519::PublicKey::from_slice(peer_public).map_err(|_| FermataError::InvalidKeyMaterial)?;
    let mut raw_sk: [u8; X25519_KEY_LEN] = secret
        .try_into()
        .map_err(|_| FermataError::InvalidKeyMaterial)?;
    let sk = x25519::SecretKey::new(raw_sk);
    zeroize_slice(&mut raw_sk);
    let dh = peer_pk.dh(&sk).map_err(|_| FermataError::HandshakeFailed)?;
    Ok(SecretBytes::from_vec(dh.to_vec()))
}

/// Generates a new FIPS 203 `ML-KEM-768` 64-byte private seed and 1184-byte encapsulation key.
pub fn mlkem768_keygen() -> Result<(SecretBytes, Vec<u8>), FermataError> {
    let mut raw_seed = random_array::<MLKEM768_SEED_LEN>()?;
    let seed = MlKemSeed::from(raw_seed);
    let dk = DecapsulationKey::<MlKem768>::from_seed(seed);
    let ek_bytes = dk.encapsulation_key().to_bytes().to_vec();
    let secret = SecretBytes::from_vec(raw_seed.to_vec());
    zeroize_slice(&mut raw_seed);
    Ok((secret, ek_bytes))
}

/// Validates a serialized 1184-byte `ML-KEM-768` encapsulation key.
pub fn mlkem768_validate_ek(ek_bytes: &[u8]) -> Result<(), FermataError> {
    let ek_arr: [u8; MLKEM768_EK_LEN] = ek_bytes
        .try_into()
        .map_err(|_| FermataError::InvalidKeyMaterial)?;
    let _ = EncapsulationKey::<MlKem768>::new(&Array::from(ek_arr))
        .map_err(|_| FermataError::InvalidKeyMaterial)?;
    Ok(())
}

/// Result of hybrid `X25519 + ML-KEM-768` encapsulation.
pub struct HybridEncapOutput {
    /// Ephemeral `X25519` public key sent to the recipient.
    pub ephemeral_x25519_pk: [u8; X25519_KEY_LEN],
    /// `ML-KEM-768` ciphertext (1088 bytes) sent to the recipient.
    pub mlkem_ciphertext: Vec<u8>,
    /// Combined 32-byte post-quantum hybrid shared secret.
    pub shared_secret: SecretBytes,
}

fn combine_hybrid_shared_secret(
    ss_x25519: &[u8; X25519_KEY_LEN],
    ss_mlkem: &[u8; 32],
    eph_x25519_pk: &[u8; X25519_KEY_LEN],
    recipient_x25519_pk: &[u8; X25519_KEY_LEN],
    mlkem_ct: &[u8],
    recipient_mlkem_ek: &[u8],
) -> SecretBytes {
    // Domain-separated IND-CCA2 combiner binding both shared secrets, ciphertexts, and public keys.
    let mut hasher = blake3::Hasher::new_derive_key(HYBRID_KEM_CONTEXT);
    hasher.update(ss_x25519);
    hasher.update(ss_mlkem);
    hasher.update(eph_x25519_pk);
    hasher.update(recipient_x25519_pk);
    hasher.update(mlkem_ct);
    hasher.update(recipient_mlkem_ek);
    let mut out = SecretBytes::zeroed(SYMMETRIC_KEY_LEN);
    out.as_mut_slice()
        .copy_from_slice(hasher.finalize().as_bytes());
    out
}

/// Performs hybrid `X25519 + ML-KEM-768` encapsulation to a recipient's public keys.
pub fn hybrid_kem_encap(
    recipient_x25519_pk: &[u8; X25519_KEY_LEN],
    recipient_mlkem_ek: &[u8],
) -> Result<HybridEncapOutput, FermataError> {
    // 1. Validate recipient public keys.
    let r_x25519 = x25519::PublicKey::from_slice(recipient_x25519_pk)
        .map_err(|_| FermataError::InvalidKeyMaterial)?;
    let ek_arr: [u8; MLKEM768_EK_LEN] = recipient_mlkem_ek
        .try_into()
        .map_err(|_| FermataError::InvalidKeyMaterial)?;
    let r_mlkem = EncapsulationKey::<MlKem768>::new(&Array::from(ek_arr))
        .map_err(|_| FermataError::InvalidKeyMaterial)?;

    // 2. Ephemeral X25519 key agreement.
    let (eph_secret_bytes, eph_public) = x25519_keygen()?;
    let mut eph_secret_arr: [u8; X25519_KEY_LEN] = eph_secret_bytes
        .as_slice()
        .try_into()
        .map_err(|_| FermataError::InvalidKeyMaterial)?;
    let eph_secret = x25519::SecretKey::new(eph_secret_arr);
    zeroize_slice(&mut eph_secret_arr);
    let dh_out = r_x25519
        .dh(&eph_secret)
        .map_err(|_| FermataError::InvalidKeyMaterial)?;

    // 3. ML-KEM-768 encapsulation using fresh OS CSPRNG seed.
    let mut mlkem_m = random_array::<32>()?;
    let (mlkem_ct, mlkem_ss) = r_mlkem.encapsulate_deterministic(&B32::from(mlkem_m));
    zeroize_slice(&mut mlkem_m);

    let mut mlkem_ss_arr = [0u8; 32];
    mlkem_ss_arr.copy_from_slice(mlkem_ss.as_slice());

    let shared_secret = combine_hybrid_shared_secret(
        &dh_out,
        &mlkem_ss_arr,
        &eph_public,
        recipient_x25519_pk,
        mlkem_ct.as_slice(),
        recipient_mlkem_ek,
    );
    zeroize_slice(&mut mlkem_ss_arr);

    Ok(HybridEncapOutput {
        ephemeral_x25519_pk: eph_public,
        mlkem_ciphertext: mlkem_ct.as_slice().to_vec(),
        shared_secret,
    })
}

/// Performs hybrid `X25519 + ML-KEM-768` decapsulation using the recipient's private keys.
pub fn hybrid_kem_decap(
    recipient_x25519_secret: &[u8],
    recipient_x25519_public: &[u8; X25519_KEY_LEN],
    recipient_mlkem_seed: &[u8],
    recipient_mlkem_ek: &[u8],
    ephemeral_x25519_pk: &[u8; X25519_KEY_LEN],
    mlkem_ciphertext: &[u8],
) -> Result<SecretBytes, FermataError> {
    let eph_pk = x25519::PublicKey::from_slice(ephemeral_x25519_pk)
        .map_err(|_| FermataError::DecryptionFailed)?;
    let mut x_sk_arr: [u8; X25519_KEY_LEN] = recipient_x25519_secret
        .try_into()
        .map_err(|_| FermataError::InvalidKeyMaterial)?;
    let x_sk = x25519::SecretKey::new(x_sk_arr);
    zeroize_slice(&mut x_sk_arr);
    let dh_out = eph_pk
        .dh(&x_sk)
        .map_err(|_| FermataError::DecryptionFailed)?;

    let mut seed_arr: [u8; MLKEM768_SEED_LEN] = recipient_mlkem_seed
        .try_into()
        .map_err(|_| FermataError::InvalidKeyMaterial)?;
    let dk = DecapsulationKey::<MlKem768>::from_seed(MlKemSeed::from(seed_arr));
    zeroize_slice(&mut seed_arr);

    let ct_arr: [u8; MLKEM768_CT_LEN] = mlkem_ciphertext
        .try_into()
        .map_err(|_| FermataError::DecryptionFailed)?;
    let mlkem_ss = dk.decapsulate(&Array::from(ct_arr));

    let mut mlkem_ss_arr = [0u8; 32];
    mlkem_ss_arr.copy_from_slice(mlkem_ss.as_slice());

    let shared_secret = combine_hybrid_shared_secret(
        &dh_out,
        &mlkem_ss_arr,
        ephemeral_x25519_pk,
        recipient_x25519_public,
        mlkem_ciphertext,
        recipient_mlkem_ek,
    );
    zeroize_slice(&mut mlkem_ss_arr);

    Ok(shared_secret)
}

// =========================================================================
// Ristretto255 Oblivious Pseudorandom Function (OPRF) Primitives (RFC 9497/9807)
// =========================================================================

const OPRF_HASH_TO_GROUP_CTX: &str = "cantus.fermata.v1.oprf-ristretto255.hash-to-group";
const OPRF_DERIVE_KEY_CTX: &str = "cantus.fermata.v1.oprf-ristretto255.derive-key";

fn scalar_from_bytes_nonzero(bytes: &[u8]) -> Result<Scalar, FermataError> {
    let mut arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| FermataError::InvalidKeyMaterial)?;
    let opt = Scalar::from_canonical_bytes(arr);
    zeroize_slice(&mut arr);
    if bool::from(opt.is_none()) {
        return Err(FermataError::InvalidKeyMaterial);
    }
    let scalar = opt.unwrap_or(Scalar::ZERO);
    if scalar == Scalar::ZERO {
        return Err(FermataError::InvalidKeyMaterial);
    }
    Ok(scalar)
}

/// Deterministically derives a non-zero Ristretto255 OPRF scalar from `(oprf_seed, info)`.
pub fn oprf_derive_key_scalar(oprf_seed: &[u8], info: &[u8]) -> SecretBytes {
    let mut counter = 0u32;
    loop {
        let mut input = Vec::with_capacity(oprf_seed.len() + info.len() + 8);
        input.extend_from_slice(oprf_seed);
        input.extend_from_slice(info);
        input.extend_from_slice(&counter.to_be_bytes());
        let mut wide = [0u8; 64];
        kdf_expand_xof(OPRF_DERIVE_KEY_CTX, &input, &mut wide);
        zeroize_slice(&mut input);
        let scalar = Scalar::from_bytes_mod_order_wide(&wide);
        zeroize_slice(&mut wide);
        if scalar != Scalar::ZERO {
            let mut raw = scalar.to_bytes();
            let out = SecretBytes::from_vec(raw.to_vec());
            zeroize_slice(&mut raw);
            return out;
        }
        counter = counter.wrapping_add(1);
    }
}

/// Blinds `input` (e.g., user password) onto Ristretto255 using a fresh CSPRNG non-zero scalar `r`,
/// returning `(blind_scalar_bytes, compressed_blinded_element)`.
pub fn oprf_blind(input: &[u8]) -> Result<(SecretBytes, [u8; 32]), FermataError> {
    let mut uniform = [0u8; 64];
    kdf_expand_xof(OPRF_HASH_TO_GROUP_CTX, input, &mut uniform);
    let point = RistrettoPoint::from_uniform_bytes(&uniform);
    zeroize_slice(&mut uniform);
    if point.is_identity() {
        return Err(FermataError::InvalidKeyMaterial);
    }

    let blind = loop {
        let mut wide = random_array::<64>()?;
        let candidate = Scalar::from_bytes_mod_order_wide(&wide);
        zeroize_slice(&mut wide);
        if candidate != Scalar::ZERO {
            break candidate;
        }
    };

    let blinded = (blind * point).compress().to_bytes();
    let mut raw_blind = blind.to_bytes();
    let secret_blind = SecretBytes::from_vec(raw_blind.to_vec());
    zeroize_slice(&mut raw_blind);
    Ok((secret_blind, blinded))
}

/// Server-side Ristretto255 OPRF evaluation: multiplies a validated non-identity `blinded_element`
/// by the user's non-zero OPRF scalar `key_scalar`.
pub fn oprf_evaluate(
    key_scalar: &[u8],
    blinded_element: &[u8; 32],
) -> Result<[u8; 32], FermataError> {
    let k = scalar_from_bytes_nonzero(key_scalar)?;
    let Some(point) = CompressedRistretto(*blinded_element).decompress() else {
        return Err(FermataError::HandshakeFailed);
    };
    if point.is_identity() {
        return Err(FermataError::HandshakeFailed);
    }
    let evaluated = k * point;
    if evaluated.is_identity() {
        return Err(FermataError::HandshakeFailed);
    }
    Ok(evaluated.compress().to_bytes())
}

/// Client-side Ristretto255 OPRF unblinding: computes `blind^{-1} * evaluated_element`, rejecting
/// invalid encodings and identity points.
pub fn oprf_unblind(
    blind_scalar: &[u8],
    evaluated_element: &[u8; 32],
) -> Result<[u8; 32], FermataError> {
    let r = scalar_from_bytes_nonzero(blind_scalar)?;
    let Some(point) = CompressedRistretto(*evaluated_element).decompress() else {
        return Err(FermataError::HandshakeFailed);
    };
    if point.is_identity() {
        return Err(FermataError::HandshakeFailed);
    }
    let unblinded = r.invert() * point;
    if unblinded.is_identity() {
        return Err(FermataError::HandshakeFailed);
    }
    Ok(unblinded.compress().to_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[allow(unsafe_code)]
    fn wipe_on_drop_zeroes_the_buffer_in_place() {
        let mut slot = core::mem::ManuallyDrop::new(WipeOnDrop([0xA5u8; 32]));
        assert_eq!(slot.0, [0xA5u8; 32]);
        // SAFETY: `slot` is a live value that is dropped exactly once here and only read (as plain
        // bytes, which stay valid after `drop`) afterwards.
        unsafe { core::mem::ManuallyDrop::drop(&mut slot) };
        assert_eq!(slot.0, [0u8; 32]);
    }

    #[test]
    fn argon2_params_enforce_anti_dos_and_production_floor() {
        assert!(Argon2Params::INTERACTIVE.validate_bounds().is_ok());
        assert!(Argon2Params::MIN_PRODUCTION.validate_bounds().is_ok());
        assert!(
            Argon2Params::INTERACTIVE
                .meets_floor(Argon2Params::MIN_PRODUCTION)
                .is_ok()
        );
        assert!(
            Argon2Params::TEST_FAST
                .meets_floor(Argon2Params::MIN_PRODUCTION)
                .is_err()
        );
        assert_eq!(
            Argon2Params::MIN_PRODUCTION,
            Argon2Params {
                memory_kib: 19_456,
                iterations: 2,
                lanes: 1,
            }
        );
        // The previous 16 MiB floor no longer satisfies the production minimum.
        assert!(
            Argon2Params {
                memory_kib: 16_384,
                iterations: 2,
                lanes: 1,
            }
            .meets_floor(Argon2Params::MIN_PRODUCTION)
            .is_err()
        );

        let invalid = [
            Argon2Params {
                memory_kib: 0,
                iterations: 2,
                lanes: 1,
            },
            Argon2Params {
                memory_kib: 512,
                iterations: 2,
                lanes: 1,
            },
            Argon2Params {
                memory_kib: 1_000_000,
                iterations: 2,
                lanes: 1,
            },
            Argon2Params {
                memory_kib: 16_384,
                iterations: 0,
                lanes: 1,
            },
            Argon2Params {
                memory_kib: 16_384,
                iterations: 64,
                lanes: 1,
            },
            Argon2Params {
                memory_kib: 16_384,
                iterations: 2,
                lanes: 0,
            },
        ];
        for p in invalid {
            assert_eq!(p.validate_bounds(), Err(FermataError::PasswordKdfFailed));
            assert_eq!(
                pwhash_argon2id(b"pw", &[7u8; 16], p),
                Err(FermataError::PasswordKdfFailed)
            );
        }
    }
}
