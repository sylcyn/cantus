//! Personal Recovery Kits and `Argon2id` password-based vault key wrapping.
//!
//! Recovery keys carry 256 bits of OS-CSPRNG entropy plus a 16-bit `BLAKE3` checksum formatted in
//! typo-resistant Crockford Base32 groups (`XXXX-XXXX-...`).

use core::fmt;

use cantus_tonic::SecretBytes;
use cantus_tonic::codec::{WireDecoder, WireEncoder};
use cantus_tonic::secret::{ct_eq, zeroize_slice};

use crate::error::FermataError;
use crate::keys::UserMasterKey;
use crate::prim::{self, AEAD_NONCE_LEN, Argon2Params, SYMMETRIC_KEY_LEN};

const CROCKFORD_ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const RECOVERY_CHECKSUM_CTX: &str = "cantus.fermata.v1.recovery-kit.checksum";
const RECOVERY_CODE_CHECKSUM_CTX: &str = "cantus.fermata.v1.recovery-code.checksum";
const RECOVERY_WRAP_CTX: &str = "cantus.fermata.v1.recovery-kit.wrap-key";
const RECOVERY_WRAP_AAD: &[u8] = b"cantus.fermata.v1.recovery-wrap";
const PASSWORD_WRAP_AAD: &[u8] = b"cantus.fermata.v1.password-wrap";
const RECOVERY_RAW_BYTES: usize = 32;
const RECOVERY_CHECKSUM_BYTES: usize = 2;
const RECOVERY_TOTAL_BYTES: usize = RECOVERY_RAW_BYTES + RECOVERY_CHECKSUM_BYTES;
const RECOVERY_CODE_RAW_BYTES: usize = 16;
const RECOVERY_CODE_CHARS: usize = 28;
const RECOVERY_GROUP_LEN: usize = 4;

/// 256-bit Personal Recovery Key capable of independently restoring a [`UserMasterKey`].
pub struct RecoveryKit {
    secret: SecretBytes,
}

impl RecoveryKit {
    /// Generates a new 256-bit Personal Recovery Kit from the OS CSPRNG.
    pub fn generate() -> Result<Self, FermataError> {
        let raw = prim::WipeOnDrop(prim::random_array::<RECOVERY_RAW_BYTES>()?);
        Ok(Self {
            secret: SecretBytes::from_vec(raw.0.to_vec()),
        })
    }

    /// Rebuild a kit from the 32 raw bytes of [`Self::as_bytes`].
    pub fn from_bytes(secret: SecretBytes) -> Result<Self, FermataError> {
        if secret.len() != RECOVERY_RAW_BYTES {
            return Err(FermataError::InvalidRecoveryKit);
        }
        Ok(Self { secret })
    }

    /// Raw key bytes, for a private binary file that has its own framing.
    pub fn as_bytes(&self) -> &[u8] {
        self.secret.as_slice()
    }

    /// Formats the recovery kit as a printable hyphenated Crockford Base32 string with checksum.
    ///
    /// Example grouping: `XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXX`.
    ///
    /// The returned `String` is an ordinary heap allocation that is not wiped when dropped. Prefer
    /// [`Self::to_printable_secret`] unless the text is handed straight to the user.
    pub fn to_printable(&self) -> String {
        String::from_utf8_lossy(self.to_printable_secret().as_slice()).into_owned()
    }

    /// Formats the recovery kit like [`Self::to_printable`], returning the ASCII text in a
    /// [`SecretBytes`] buffer that is wiped on drop (including on early returns and unwinding).
    pub fn to_printable_secret(&self) -> SecretBytes {
        let mut payload = prim::WipeOnDrop([0u8; RECOVERY_TOTAL_BYTES]);
        payload.0[..RECOVERY_RAW_BYTES].copy_from_slice(self.secret.as_slice());
        let checksum = recovery_checksum(self.secret.as_slice());
        payload.0[RECOVERY_RAW_BYTES..].copy_from_slice(&checksum);

        let encoded = SecretBytes::from_vec(encode_crockford_base32(&payload.0).into_bytes());
        let mut grouped = Vec::with_capacity(encoded.len() + encoded.len() / RECOVERY_GROUP_LEN);
        for (i, &ch) in encoded.as_slice().iter().enumerate() {
            if i > 0 && i % RECOVERY_GROUP_LEN == 0 {
                grouped.push(b'-');
            }
            grouped.push(ch);
        }
        SecretBytes::from_vec(grouped)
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
    /// without exposing raw recovery key bytes (e.g., for standalone encrypted backups).
    pub fn derive_subkey(&self, context: &str) -> Result<crate::keys::EpochKey, FermataError> {
        let mut derived = prim::kdf_derive_key(context, self.secret.as_slice());
        let key_id = crate::keys::KeyId::derive(context, &derived);
        let secret = SecretBytes::from_vec(derived.to_vec());
        zeroize_slice(&mut derived);
        crate::keys::EpochKey::from_bytes(key_id, 1, secret)
    }

    /// Wraps a [`UserMasterKey`] so it can later be recovered offline with this kit.
    pub fn wrap_master_key(&self, master_key: &UserMasterKey) -> Result<Vec<u8>, FermataError> {
        let nonce = prim::random_array::<AEAD_NONCE_LEN>()?;
        let mut wrap_key = prim::kdf_derive_key(RECOVERY_WRAP_CTX, self.secret.as_slice());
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

/// Human-friendly 28-character hyphenated recovery token (`XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX`).
///
/// Packs 128 bits of OS-CSPRNG entropy plus a 12-bit domain-separated `BLAKE3` checksum
/// (`140 bits = 28 Crockford Base32 chars = 7 exact 4-character hyphenated groups`) with
/// zero trailing partial block, case-insensitive input, and visual typo normalization
/// (`O` -> `0`, `I`/`L` -> `1`).
pub struct RecoveryCode {
    secret: SecretBytes,
}

impl RecoveryCode {
    /// Generates a new 128-bit hyphenated [`RecoveryCode`] from the OS CSPRNG.
    pub fn generate() -> Result<Self, FermataError> {
        let mut raw = prim::random_array::<RECOVERY_CODE_RAW_BYTES>()?;
        let secret = SecretBytes::from_vec(raw.to_vec());
        zeroize_slice(&mut raw);
        Ok(Self { secret })
    }

    /// Formats the code in the canonical 28-character hyphenated format:
    /// `XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX`.
    ///
    /// The returned `String` is an ordinary heap allocation that is not wiped when dropped. Prefer
    /// [`Self::to_printable_secret`] unless the text is handed straight to the user.
    pub fn to_printable(&self) -> String {
        String::from_utf8_lossy(self.to_printable_secret().as_slice()).into_owned()
    }

    /// Formats the code like [`Self::to_printable`], returning the ASCII text in a
    /// [`SecretBytes`] buffer that is wiped on drop (including on early returns and unwinding).
    pub fn to_printable_secret(&self) -> SecretBytes {
        let mut payload = prim::WipeOnDrop([0u8; 18]);
        payload.0[..RECOVERY_CODE_RAW_BYTES].copy_from_slice(self.secret.as_slice());
        let checksum = recovery_code_checksum(self.secret.as_slice());
        payload.0[16] = checksum[0];
        payload.0[17] = checksum[1];

        // Characters plus one hyphen between each pair of groups, written straight into the
        // wiped buffer so no intermediate copy of the text is left behind.
        let mut grouped =
            SecretBytes::zeroed(RECOVERY_CODE_CHARS + RECOVERY_CODE_CHARS / RECOVERY_GROUP_LEN - 1);
        let out = grouped.as_mut_slice();
        let mut pos = 0usize;
        for i in 0..RECOVERY_CODE_CHARS {
            if i > 0 && i % RECOVERY_GROUP_LEN == 0 {
                out[pos] = b'-';
                pos += 1;
            }
            let bit_offset = i * 5;
            let byte_idx = bit_offset / 8;
            let bit_in_byte = bit_offset % 8;
            let two_bytes = u16::from_be_bytes([payload.0[byte_idx], payload.0[byte_idx + 1]]);
            let idx = ((two_bytes >> (11 - bit_in_byte)) & 0x1f) as usize;
            out[pos] = CROCKFORD_ALPHABET[idx];
            pos += 1;
        }
        grouped
    }

    /// Parses and checksum-verifies a 28-character hyphenated recovery token.
    ///
    /// Ignores hyphens and whitespace, is case-insensitive, and normalizes `O` -> `0`,
    /// `I`/`L` -> `1`.
    pub fn from_printable(input: &str) -> Result<Self, FermataError> {
        let mut symbols = [0u8; RECOVERY_CODE_CHARS];
        let mut count = 0usize;
        for &b in input.as_bytes() {
            if b == b'-' || b.is_ascii_whitespace() {
                continue;
            }
            if count >= RECOVERY_CODE_CHARS {
                zeroize_slice(&mut symbols);
                return Err(FermataError::InvalidRecoveryKit);
            }
            let Some(val) = decode_crockford_char(b) else {
                zeroize_slice(&mut symbols);
                return Err(FermataError::InvalidRecoveryKit);
            };
            symbols[count] = val;
            count += 1;
        }
        if count != RECOVERY_CODE_CHARS {
            zeroize_slice(&mut symbols);
            return Err(FermataError::InvalidRecoveryKit);
        }

        let mut out = [0u8; 18];
        let mut bit_buf: u32 = 0;
        let mut bits: u32 = 0;
        let mut byte_pos = 0usize;
        for &val in &symbols {
            bit_buf = (bit_buf << 5) | u32::from(val);
            bits += 5;
            if bits >= 8 {
                bits -= 8;
                out[byte_pos] = ((bit_buf >> bits) & 0xff) as u8;
                byte_pos += 1;
            }
        }
        out[17] = ((bit_buf << 4) & 0xf0) as u8;
        zeroize_slice(&mut symbols);

        let expected = recovery_code_checksum(&out[..RECOVERY_CODE_RAW_BYTES]);
        if !ct_eq(&expected, &[out[16], out[17]]) {
            zeroize_slice(&mut out);
            return Err(FermataError::InvalidRecoveryKit);
        }

        let secret = SecretBytes::from_vec(out[..RECOVERY_CODE_RAW_BYTES].to_vec());
        zeroize_slice(&mut out);
        Ok(Self { secret })
    }

    /// Parses, verifies, and returns the canonical uppercase hyphenated representation
    /// (`XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX`).
    ///
    /// The returned `String` is not wiped when dropped. Prefer [`Self::normalize_secret`].
    pub fn normalize(input: &str) -> Result<String, FermataError> {
        Ok(Self::from_printable(input)?.to_printable())
    }

    /// Like [`Self::normalize`], returning the canonical text in a [`SecretBytes`] buffer that is
    /// wiped on drop.
    pub fn normalize_secret(input: &str) -> Result<SecretBytes, FermataError> {
        Ok(Self::from_printable(input)?.to_printable_secret())
    }

    /// Exposes the raw 16-byte entropy slice.
    pub fn as_bytes(&self) -> &[u8] {
        self.secret.as_slice()
    }

    /// Computes a domain-separated keyed `BLAKE3` digest for blind server-side storage
    /// (e.g., single-use TOTP recovery code verification without persisting plaintext codes).
    pub fn keyed_digest(&self, key: &[u8; 32], context: &[u8]) -> [u8; 32] {
        let mut msg = Vec::with_capacity(context.len() + RECOVERY_CODE_RAW_BYTES);
        msg.extend_from_slice(context);
        msg.extend_from_slice(self.secret.as_slice());
        let digest = prim::keyed_hash(key, &msg);
        zeroize_slice(&mut msg);
        digest
    }

    /// Derives a domain-separated 256-bit [`crate::EpochKey`] (`epoch = 1`) from this code.
    pub fn derive_subkey(&self, context: &str) -> Result<crate::keys::EpochKey, FermataError> {
        let mut derived = prim::kdf_derive_key(context, self.secret.as_slice());
        let key_id = crate::keys::KeyId::derive(context, &derived);
        let secret = SecretBytes::from_vec(derived.to_vec());
        zeroize_slice(&mut derived);
        crate::keys::EpochKey::from_bytes(key_id, 1, secret)
    }
}

impl fmt::Debug for RecoveryCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RecoveryCode([REDACTED])")
    }
}

/// Wraps a [`UserMasterKey`] with a password-derived `Argon2id` key (stored alongside salt/params),
/// enforcing [`Argon2Params::MIN_PRODUCTION`] by default.
pub fn wrap_master_key_with_password(
    master_key: &UserMasterKey,
    password: &[u8],
    params: Argon2Params,
) -> Result<Vec<u8>, FermataError> {
    wrap_master_key_with_password_with_floor(
        master_key,
        password,
        params,
        Argon2Params::MIN_PRODUCTION,
    )
}

/// Wraps a [`UserMasterKey`] with a password-derived `Argon2id` key while enforcing `min_floor`.
pub fn wrap_master_key_with_password_with_floor(
    master_key: &UserMasterKey,
    password: &[u8],
    params: Argon2Params,
    min_floor: Argon2Params,
) -> Result<Vec<u8>, FermataError> {
    params.meets_floor(min_floor)?;
    let salt = prim::random_array::<16>()?;
    let derived = prim::pwhash_argon2id(password, &salt, params)?;
    let wrap_key = prim::WipeOnDrop::<SYMMETRIC_KEY_LEN>(
        derived
            .as_slice()
            .try_into()
            .map_err(|_| FermataError::InvalidKeyMaterial)?,
    );
    let nonce = prim::random_array::<AEAD_NONCE_LEN>()?;

    let mut aad_enc = WireEncoder::new();
    aad_enc.write_bytes(PASSWORD_WRAP_AAD)?;
    aad_enc.write_u32(params.memory_kib);
    aad_enc.write_u32(params.iterations);
    aad_enc.write_u32(params.lanes);
    aad_enc.write_bytes(&salt)?;
    let aad = aad_enc.finish();

    let ct = prim::aead_seal(&wrap_key.0, &nonce, &aad, master_key.as_bytes());
    drop(wrap_key);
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
    let wrap_key = prim::WipeOnDrop::<SYMMETRIC_KEY_LEN>(
        derived
            .as_slice()
            .try_into()
            .map_err(|_| FermataError::InvalidKeyMaterial)?,
    );

    let mut aad_enc = WireEncoder::new();
    aad_enc.write_bytes(PASSWORD_WRAP_AAD)?;
    aad_enc.write_u32(memory_kib);
    aad_enc.write_u32(iterations);
    aad_enc.write_u32(lanes);
    aad_enc.write_bytes(&salt)?;
    let aad = aad_enc.finish();

    let pt = prim::aead_open(&wrap_key.0, &nonce, &aad, ct);
    drop(wrap_key);

    UserMasterKey::from_bytes(SecretBytes::from_vec(pt?))
}

fn recovery_checksum(secret: &[u8]) -> [u8; RECOVERY_CHECKSUM_BYTES] {
    let digest = prim::kdf_derive_key(RECOVERY_CHECKSUM_CTX, secret);
    [digest[0], digest[1]]
}

fn recovery_code_checksum(secret: &[u8]) -> [u8; 2] {
    let digest = prim::kdf_derive_key(RECOVERY_CODE_CHECKSUM_CTX, secret);
    [digest[0], digest[1] & 0xf0]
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
    // One byte beyond a valid kit so over-long input is rejected by the callers' length check
    // without `out` ever reallocating (which would strand an unwiped copy of the decoded prefix).
    let mut out = Vec::with_capacity(RECOVERY_TOTAL_BYTES + 1);
    let mut buffer: u32 = 0;
    let mut bits: u32 = 0;

    for &b in input.as_bytes() {
        if b == b'-' || b.is_ascii_whitespace() {
            continue;
        }
        let Some(val) = decode_crockford_char(b) else {
            zeroize_slice(&mut out);
            return Err(FermataError::InvalidRecoveryKit);
        };
        buffer = (buffer << 5) | u32::from(val);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            if out.len() == out.capacity() {
                zeroize_slice(&mut out);
                return Err(FermataError::InvalidRecoveryKit);
            }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn printable_secret_matches_printable_and_round_trips() -> Result<(), FermataError> {
        let kit = RecoveryKit::generate()?;
        let secret_text = kit.to_printable_secret();
        let text = kit.to_printable();
        assert_eq!(secret_text.as_slice(), text.as_bytes());
        assert_eq!(text.len(), 68);
        assert_eq!(text.split('-').count(), 14);
        let restored = RecoveryKit::from_printable(&text)?;
        assert_eq!(restored.to_printable(), text);
        Ok(())
    }

    #[test]
    fn recovery_code_printable_secret_matches_printable_and_round_trips() -> Result<(), FermataError>
    {
        let code = RecoveryCode::generate()?;
        let secret_text = code.to_printable_secret();
        let text = code.to_printable();
        assert_eq!(secret_text.as_slice(), text.as_bytes());
        assert_eq!(text.len(), RECOVERY_CODE_CHARS + 6);
        assert_eq!(text.split('-').count(), 7);
        let messy = text.to_lowercase().replace('-', " ");
        assert_eq!(
            RecoveryCode::normalize_secret(&messy)?.as_slice(),
            text.as_bytes()
        );
        assert_eq!(
            RecoveryCode::from_printable(&text)?.as_bytes(),
            code.as_bytes()
        );
        Ok(())
    }

    #[test]
    fn decode_rejects_bad_characters_and_over_long_input_without_growing() {
        let kit_text = RecoveryKit::generate().map(|k| k.to_printable());
        let Ok(text) = kit_text else {
            return;
        };
        // A bad character after a valid prefix is rejected.
        let mut bad = text.clone();
        bad.push('!');
        assert_eq!(
            decode_crockford_base32(&bad),
            Err(FermataError::InvalidRecoveryKit)
        );
        // Input that would decode to more bytes than a kit holds is rejected before the output
        // buffer could reallocate.
        let long = format!("{text}{text}");
        assert_eq!(
            decode_crockford_base32(&long),
            Err(FermataError::InvalidRecoveryKit)
        );
        assert_eq!(
            RecoveryKit::from_printable(&long).err(),
            Some(FermataError::InvalidRecoveryKit)
        );
        assert_eq!(
            decode_crockford_base32(&text).map(|v| v.len()),
            Ok(RECOVERY_TOTAL_BYTES)
        );
    }
}
