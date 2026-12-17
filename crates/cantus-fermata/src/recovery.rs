//! Personal Recovery Kits and `Argon2id` password-based vault key wrapping.
//!
//! Recovery keys carry 256 bits of OS-CSPRNG entropy plus a 16-bit `BLAKE3` checksum formatted in
//! typo-resistant Crockford Base32 groups (`XXXX-XXXX-...`).

use core::fmt;

use cantus_core::SecretBytes;
use cantus_core::codec::{WireDecoder, WireEncoder};
use cantus_core::secret::{ct_eq, zeroize_slice};

use crate::error::FermataError;
use crate::keys::UserMasterKey;
use crate::prim::{self, AEAD_NONCE_LEN, Argon2Params, SYMMETRIC_KEY_LEN};

const CROCKFORD_ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const RECOVERY_CHECKSUM_CTX: &str = "cantus.fermata.v1.recovery-kit.checksum";
const RECOVERY_WRAP_CTX: &str = "cantus.fermata.v1.recovery-kit.wrap-key";
const RECOVERY_WRAP_AAD: &[u8] = b"cantus.fermata.v1.recovery-wrap";
const PASSWORD_WRAP_AAD: &[u8] = b"cantus.fermata.v1.password-wrap";
const RECOVERY_RAW_BYTES: usize = 32;
const RECOVERY_CHECKSUM_BYTES: usize = 2;
const RECOVERY_TOTAL_BYTES: usize = RECOVERY_RAW_BYTES + RECOVERY_CHECKSUM_BYTES;

/// 256-bit Personal Recovery Key capable of independently restoring a [`UserMasterKey`].
pub struct RecoveryKit {
    secret: SecretBytes,
}

impl RecoveryKit {
    /// Generates a new 256-bit Personal Recovery Kit from the OS CSPRNG.
    pub fn generate() -> Result<Self, FermataError> {
        let raw = prim::random_array::<RECOVERY_RAW_BYTES>()?;
        Ok(Self {
            secret: SecretBytes::from_vec(raw.to_vec()),
        })
    }

    /// Formats the recovery kit as a printable hyphenated Crockford Base32 string with checksum.
    ///
    /// Example grouping: `XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXX`.
    pub fn to_printable(&self) -> String {
        let mut payload = [0u8; RECOVERY_TOTAL_BYTES];
        payload[..RECOVERY_RAW_BYTES].copy_from_slice(self.secret.as_slice());
        let checksum = recovery_checksum(self.secret.as_slice());
        payload[RECOVERY_RAW_BYTES..].copy_from_slice(&checksum);

        let encoded = encode_crockford_base32(&payload);
        zeroize_slice(&mut payload);

        let mut grouped = String::with_capacity(encoded.len() + encoded.len() / 4);
        for (i, ch) in encoded.chars().enumerate() {
            if i > 0 && i % 4 == 0 {
                grouped.push('-');
            }
            grouped.push(ch);
        }
        grouped
    }

    /// Parses and checksum-verifies a printable Crockford Base32 recovery kit string.
    ///
    /// Ignores hyphens and whitespace, is case-insensitive, and normalizes common visual typos
    /// (`I`/`L` -> `1`, `O` -> `0`).
    pub fn from_printable(input: &str) -> Result<Self, FermataError> {
        let mut decoded = decode_crockford_base32(input)?;
        if decoded.len() != RECOVERY_TOTAL_BYTES {
            zeroize_slice(&mut decoded);
            return Err(FermataError::InvalidRecoveryKit);
        }

        let expected = recovery_checksum(&decoded[..RECOVERY_RAW_BYTES]);
        if !ct_eq(&expected, &decoded[RECOVERY_RAW_BYTES..]) {
            zeroize_slice(&mut decoded);
            return Err(FermataError::InvalidRecoveryKit);
        }

        let secret = SecretBytes::from_vec(decoded[..RECOVERY_RAW_BYTES].to_vec());
        zeroize_slice(&mut decoded);
        Ok(Self { secret })
    }

    /// Derives a domain-separated 256-bit [`crate::EpochKey`] (`epoch = 1`) from this recovery kit
    /// without exposing raw recovery key bytes (e.g., for standalone Signal-style encrypted backups).
    pub fn derive_subkey(&self, context: &str) -> Result<crate::keys::EpochKey, FermataError> {
        let mut derived = prim::kdf_derive_key(context, self.secret.as_slice());
        let key_id = crate::keys::KeyId::derive(context, &derived);
        let secret = SecretBytes::from_vec(derived.to_vec());
        zeroize_slice(&mut derived);
        crate::keys::EpochKey::from_bytes(key_id, 1, secret)
    }

    /// Wraps a [`UserMasterKey`] so it can later be recovered offline with this kit.
    pub fn wrap_master_key(&self, master_key: &UserMasterKey) -> Result<Vec<u8>, FermataError> {
        let mut wrap_key = prim::kdf_derive_key(RECOVERY_WRAP_CTX, self.secret.as_slice());
        let nonce = prim::random_array::<AEAD_NONCE_LEN>()?;
        let ct = prim::aead_seal(&wrap_key, &nonce, RECOVERY_WRAP_AAD, master_key.as_bytes());
        zeroize_slice(&mut wrap_key);
        let ct = ct?;

        let mut enc = WireEncoder::new();
        enc.write_u8(1); // recovery wrap format version
        enc.write_bytes(&nonce)?;
        enc.write_bytes(&ct)?;
        Ok(enc.finish())
    }

    /// Unwraps a previously wrapped [`UserMasterKey`] using this recovery kit.
    pub fn unwrap_master_key(&self, wrapped: &[u8]) -> Result<UserMasterKey, FermataError> {
        let mut dec = WireDecoder::new(wrapped);
        let ver = dec.read_u8()?;
        if ver != 1 {
            return Err(FermataError::UnsupportedVersion(ver));
        }
        let nonce_slice = dec.read_bytes()?;
        let ct = dec.read_bytes()?;
        dec.finish()?;

        let nonce: [u8; AEAD_NONCE_LEN] = nonce_slice
            .try_into()
            .map_err(|_| FermataError::InvalidEnvelope)?;
        let mut wrap_key = prim::kdf_derive_key(RECOVERY_WRAP_CTX, self.secret.as_slice());
        let pt = prim::aead_open(&wrap_key, &nonce, RECOVERY_WRAP_AAD, ct);
        zeroize_slice(&mut wrap_key);

        UserMasterKey::from_bytes(SecretBytes::from_vec(pt?))
    }
}

impl fmt::Debug for RecoveryKit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RecoveryKit([REDACTED])")
    }
}

/// Wraps a [`UserMasterKey`] with a password-derived `Argon2id` key (stored alongside salt/params).
pub fn wrap_master_key_with_password(
    master_key: &UserMasterKey,
    password: &[u8],
    params: Argon2Params,
) -> Result<Vec<u8>, FermataError> {
    let salt = prim::random_array::<16>()?;
    let derived = prim::pwhash_argon2id(password, &salt, params)?;
    let mut wrap_key: [u8; SYMMETRIC_KEY_LEN] = derived
        .as_slice()
        .try_into()
        .map_err(|_| FermataError::InvalidKeyMaterial)?;
    let nonce = prim::random_array::<AEAD_NONCE_LEN>()?;

    let mut aad_enc = WireEncoder::new();
    aad_enc.write_bytes(PASSWORD_WRAP_AAD)?;
    aad_enc.write_u32(params.memory_kib);
    aad_enc.write_u32(params.iterations);
    aad_enc.write_u32(params.lanes);
    aad_enc.write_bytes(&salt)?;
    let aad = aad_enc.finish();

    let ct = prim::aead_seal(&wrap_key, &nonce, &aad, master_key.as_bytes());
    zeroize_slice(&mut wrap_key);
    let ct = ct?;

    let mut enc = WireEncoder::new();
    enc.write_u8(1);
    enc.write_u32(params.memory_kib);
    enc.write_u32(params.iterations);
    enc.write_u32(params.lanes);
    enc.write_bytes(&salt)?;
    enc.write_bytes(&nonce)?;
    enc.write_bytes(&ct)?;
    Ok(enc.finish())
}

/// Unwraps a [`UserMasterKey`] from a password-wrapped blob using `Argon2id`.
pub fn unwrap_master_key_with_password(
    wrapped: &[u8],
    password: &[u8],
) -> Result<UserMasterKey, FermataError> {
    let mut dec = WireDecoder::new(wrapped);
    let ver = dec.read_u8()?;
    if ver != 1 {
        return Err(FermataError::UnsupportedVersion(ver));
    }
    let memory_kib = dec.read_u32()?;
    let iterations = dec.read_u32()?;
    let lanes = dec.read_u32()?;
    let salt: [u8; 16] = dec
        .read_bytes()?
        .try_into()
        .map_err(|_| FermataError::InvalidEnvelope)?;
    let nonce: [u8; AEAD_NONCE_LEN] = dec
        .read_bytes()?
        .try_into()
        .map_err(|_| FermataError::InvalidEnvelope)?;
    let ct = dec.read_bytes()?;
    dec.finish()?;

    let params = Argon2Params {
        memory_kib,
        iterations,
        lanes,
    };
    let derived = prim::pwhash_argon2id(password, &salt, params)?;
    let mut wrap_key: [u8; SYMMETRIC_KEY_LEN] = derived
        .as_slice()
        .try_into()
        .map_err(|_| FermataError::InvalidKeyMaterial)?;

    let mut aad_enc = WireEncoder::new();
    aad_enc.write_bytes(PASSWORD_WRAP_AAD)?;
    aad_enc.write_u32(memory_kib);
    aad_enc.write_u32(iterations);
    aad_enc.write_u32(lanes);
    aad_enc.write_bytes(&salt)?;
    let aad = aad_enc.finish();

    let pt = prim::aead_open(&wrap_key, &nonce, &aad, ct);
    zeroize_slice(&mut wrap_key);

    UserMasterKey::from_bytes(SecretBytes::from_vec(pt?))
}

fn recovery_checksum(secret: &[u8]) -> [u8; RECOVERY_CHECKSUM_BYTES] {
    let digest = prim::kdf_derive_key(RECOVERY_CHECKSUM_CTX, secret);
    [digest[0], digest[1]]
}

fn encode_crockford_base32(bytes: &[u8]) -> String {
    let mut out = String::with_capacity((bytes.len() * 8).div_ceil(5));
    let mut buffer: u32 = 0;
    let mut bits: u32 = 0;

    for &b in bytes {
        buffer = (buffer << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            let idx = ((buffer >> bits) & 0x1f) as usize;
            out.push(CROCKFORD_ALPHABET[idx] as char);
        }
    }
    if bits > 0 {
        let idx = ((buffer << (5 - bits)) & 0x1f) as usize;
        out.push(CROCKFORD_ALPHABET[idx] as char);
    }
    out
}

fn decode_crockford_char(b: u8) -> Option<u8> {
    match b {
        b'0' | b'O' | b'o' => Some(0),
        b'1' | b'I' | b'i' | b'L' | b'l' => Some(1),
        b'2'..=b'9' => Some(b - b'0'),
        b'A'..=b'H' => Some(b - b'A' + 10),
        b'a'..=b'h' => Some(b - b'a' + 10),
        b'J' | b'K' => Some(b - b'J' + 18),
        b'j' | b'k' => Some(b - b'j' + 18),
        b'M' | b'N' => Some(b - b'M' + 20),
        b'm' | b'n' => Some(b - b'm' + 20),
        b'P'..=b'T' => Some(b - b'P' + 22),
        b'p'..=b't' => Some(b - b'p' + 22),
        b'V'..=b'Z' => Some(b - b'V' + 27),
        b'v'..=b'z' => Some(b - b'v' + 27),
        _ => None,
    }
}

fn decode_crockford_base32(input: &str) -> Result<Vec<u8>, FermataError> {
    let mut out = Vec::with_capacity(RECOVERY_TOTAL_BYTES);
    let mut buffer: u32 = 0;
    let mut bits: u32 = 0;

    for &b in input.as_bytes() {
        if b == b'-' || b.is_ascii_whitespace() {
            continue;
        }
        let val = decode_crockford_char(b).ok_or(FermataError::InvalidRecoveryKit)?;
        buffer = (buffer << 5) | u32::from(val);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((buffer >> bits) & 0xff) as u8);
        }
    }

    // Trailing leftover bits must be zero padding.
    if bits > 0 && (buffer & ((1u32 << bits) - 1)) != 0 {
        zeroize_slice(&mut out);
        return Err(FermataError::InvalidRecoveryKit);
    }

    Ok(out)
}
