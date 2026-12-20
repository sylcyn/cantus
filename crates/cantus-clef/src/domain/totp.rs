//! Zero-dependency RFC 6238 TOTP / RFC 4226 HOTP multi-factor authentication.
//!
//! Uses standard HMAC-SHA1 (RFC 3174 / RFC 2104) for full interoperability with hardware and
//! mobile authenticator apps (`otpauth://totp/...`), with constant-time code comparison and
//! replay tracking.

use cantus_fermata::random_array;
use cantus_tonic::SecretBytes;
use cantus_tonic::secret::{ct_eq, zeroize_slice};

use crate::error::ClefError;

const BASE32_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const SHA1_BLOCK_LEN: usize = 64;
const SHA1_DIGEST_LEN: usize = 20;

/// Configuration for RFC 6238 TOTP generation and verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TotpConfig {
    /// Number of decimal digits (standard: `6`).
    pub digits: u32,
    /// Time step duration in seconds (standard: `30`).
    pub period_secs: u64,
    /// Permitted clock-skew window in steps on either side (standard: `1` => +/- 30s).
    pub skew_steps: u64,
}

impl Default for TotpConfig {
    fn default() -> Self {
        Self {
            digits: 6,
            period_secs: 30,
            skew_steps: 1,
        }
    }
}

/// 160-bit shared TOTP secret held in zeroizing memory.
pub struct TotpSecret {
    secret: SecretBytes,
}

impl TotpSecret {
    /// Generates a new 160-bit (20-byte) TOTP secret from the OS CSPRNG.
    pub fn generate() -> Result<Self, ClefError> {
        let mut raw = random_array::<20>()?;
        let secret = SecretBytes::from_vec(raw.to_vec());
        zeroize_slice(&mut raw);
        Ok(Self { secret })
    }

    /// Reconstructs a `TotpSecret` from raw secret bytes.
    pub fn from_bytes(secret: SecretBytes) -> Result<Self, ClefError> {
        if secret.len() < 16 {
            return Err(ClefError::InvalidTotpCode);
        }
        Ok(Self { secret })
    }

    /// Exposes the raw secret bytes for encrypted storage inside a `Fermata` envelope.
    pub fn as_bytes(&self) -> &[u8] {
        self.secret.as_slice()
    }

    /// Encodes the secret in standard RFC 4648 Base32 (no padding) for authenticator QR provisioning.
    pub fn to_base32(&self) -> String {
        encode_rfc4648_base32(self.secret.as_slice())
    }

    /// Builds an `otpauth://totp/...` provisioning URI compatible with standard authenticator apps.
    pub fn otpauth_uri(&self, issuer: &str, account_label: &str, config: TotpConfig) -> String {
        format!(
            "otpauth://totp/{issuer}:{account_label}?secret={}&issuer={issuer}&digits={}&period={}",
            self.to_base32(),
            config.digits,
            config.period_secs
        )
    }

    /// Computes the TOTP code for `unix_secs`.
    pub fn generate_code(&self, unix_secs: u64, config: TotpConfig) -> u32 {
        let step = unix_secs / config.period_secs.max(1);
        hotp_sha1(self.secret.as_slice(), step, config.digits)
    }

    /// Verifies `code` within `+/- config.skew_steps` of `unix_secs`, rejecting replayed steps.
    ///
    /// On success, returns the matched time step `u64` which the caller should persist as
    /// `last_used_step` to block code reuse within the same window.
    pub fn verify_code(
        &self,
        code: u32,
        unix_secs: u64,
        last_used_step: Option<u64>,
        config: TotpConfig,
    ) -> Result<u64, ClefError> {
        let current_step = unix_secs / config.period_secs.max(1);
        let start_step = current_step.saturating_sub(config.skew_steps);
        let end_step = current_step.saturating_add(config.skew_steps);
        let supplied_bytes = code.to_be_bytes();

        let mut matched_step: Option<u64> = None;
        for step in start_step..=end_step {
            let expected = hotp_sha1(self.secret.as_slice(), step, config.digits);
            if ct_eq(&expected.to_be_bytes(), &supplied_bytes) {
                matched_step = Some(step);
            }
        }

        let step = matched_step.ok_or(ClefError::InvalidTotpCode)?;
        if let Some(prev) = last_used_step
            && step <= prev
        {
            return Err(ClefError::TotpReplayDetected);
        }
        Ok(step)
    }
}

fn hotp_sha1(secret: &[u8], counter: u64, digits: u32) -> u32 {
    let mac = hmac_sha1(secret, &counter.to_be_bytes());
    let offset = usize::from(mac[SHA1_DIGEST_LEN - 1] & 0x0f);
    let bin_code = ((u32::from(mac[offset]) & 0x7f) << 24)
        | (u32::from(mac[offset + 1]) << 16)
        | (u32::from(mac[offset + 2]) << 8)
        | u32::from(mac[offset + 3]);
    let modulo = 10_u32.pow(digits.clamp(6, 8));
    bin_code % modulo
}

fn hmac_sha1(key: &[u8], msg: &[u8]) -> [u8; SHA1_DIGEST_LEN] {
    let mut k_block = [0u8; SHA1_BLOCK_LEN];
    if key.len() > SHA1_BLOCK_LEN {
        let hashed = sha1(key);
        k_block[..SHA1_DIGEST_LEN].copy_from_slice(&hashed);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36_u8; SHA1_BLOCK_LEN];
    let mut opad = [0x5c_u8; SHA1_BLOCK_LEN];
    for i in 0..SHA1_BLOCK_LEN {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }

    let mut inner_input = Vec::with_capacity(SHA1_BLOCK_LEN + msg.len());
    inner_input.extend_from_slice(&ipad);
    inner_input.extend_from_slice(msg);
    let inner_hash = sha1(&inner_input);
    zeroize_slice(&mut inner_input);

    let mut outer_input = [0u8; SHA1_BLOCK_LEN + SHA1_DIGEST_LEN];
    outer_input[..SHA1_BLOCK_LEN].copy_from_slice(&opad);
    outer_input[SHA1_BLOCK_LEN..].copy_from_slice(&inner_hash);
    let out = sha1(&outer_input);

    zeroize_slice(&mut k_block);
    zeroize_slice(&mut ipad);
    zeroize_slice(&mut opad);
    zeroize_slice(&mut outer_input);
    out
}

/// Minimal RFC 3174 SHA-1 strictly for RFC 6238 HMAC-SHA1 TOTP compatibility.
fn sha1(data: &[u8]) -> [u8; SHA1_DIGEST_LEN] {
    let mut h0: u32 = 0x6745_2301;
    let mut h1: u32 = 0xefcd_ab89;
    let mut h2: u32 = 0x98ba_dcfe;
    let mut h3: u32 = 0x1032_5476;
    let mut h4: u32 = 0xc3d2_e1f0;

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(data.len() + 72);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0x00);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.as_chunks::<64>().0 {
        let mut schedule = [0u32; 80];
        for (i, word) in schedule.iter_mut().take(16).enumerate() {
            let base = i * 4;
            *word = u32::from_be_bytes([
                chunk[base],
                chunk[base + 1],
                chunk[base + 2],
                chunk[base + 3],
            ]);
        }
        for i in 16..80 {
            schedule[i] = (schedule[i - 3] ^ schedule[i - 8] ^ schedule[i - 14] ^ schedule[i - 16])
                .rotate_left(1);
        }

        let (mut sa, mut sb, mut sc, mut sd, mut se) = (h0, h1, h2, h3, h4);
        for (idx, &wi) in schedule.iter().enumerate() {
            let (mix, round_k) = match idx {
                0..=19 => ((sb & sc) | ((!sb) & sd), 0x5a82_7999_u32),
                20..=39 => (sb ^ sc ^ sd, 0x6ed9_eba1_u32),
                40..=59 => ((sb & sc) | (sb & sd) | (sc & sd), 0x8f1b_bcdc_u32),
                _ => (sb ^ sc ^ sd, 0xca62_c1d6_u32),
            };
            let temp = sa
                .rotate_left(5)
                .wrapping_add(mix)
                .wrapping_add(se)
                .wrapping_add(round_k)
                .wrapping_add(wi);
            se = sd;
            sd = sc;
            sc = sb.rotate_left(30);
            sb = sa;
            sa = temp;
        }

        h0 = h0.wrapping_add(sa);
        h1 = h1.wrapping_add(sb);
        h2 = h2.wrapping_add(sc);
        h3 = h3.wrapping_add(sd);
        h4 = h4.wrapping_add(se);
    }

    let mut out = [0u8; SHA1_DIGEST_LEN];
    out[0..4].copy_from_slice(&h0.to_be_bytes());
    out[4..8].copy_from_slice(&h1.to_be_bytes());
    out[8..12].copy_from_slice(&h2.to_be_bytes());
    out[12..16].copy_from_slice(&h3.to_be_bytes());
    out[16..20].copy_from_slice(&h4.to_be_bytes());
    out
}

fn encode_rfc4648_base32(bytes: &[u8]) -> String {
    let mut out = String::with_capacity((bytes.len() * 8).div_ceil(5));
    let mut buffer: u32 = 0;
    let mut bits: u32 = 0;
    for &b in bytes {
        buffer = (buffer << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(BASE32_ALPHABET[((buffer >> bits) & 0x1f) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(BASE32_ALPHABET[((buffer << (5 - bits)) & 0x1f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Official RFC 6238 Appendix B test vectors (SHA-1, 8 digits, seed = "12345678901234567890").
    #[test]
    fn rfc6238_official_test_vectors() -> Result<(), ClefError> {
        let seed = b"12345678901234567890".to_vec();
        let totp = TotpSecret::from_bytes(SecretBytes::from_vec(seed))?;
        let cfg = TotpConfig {
            digits: 8,
            period_secs: 30,
            skew_steps: 0,
        };
        assert_eq!(totp.generate_code(59, cfg), 94_287_082);
        assert_eq!(totp.generate_code(1_111_111_109, cfg), 7_081_804);
        assert_eq!(totp.generate_code(1_111_111_111, cfg), 14_050_471);
        assert_eq!(totp.generate_code(1_234_567_890, cfg), 89_005_924);
        assert_eq!(totp.generate_code(2_000_000_000, cfg), 69_279_037);
        Ok(())
    }

    #[test]
    fn replay_protection_and_skew_window() -> Result<(), ClefError> {
        let totp = TotpSecret::generate()?;
        let cfg = TotpConfig::default();
        let code = totp.generate_code(1_765_800_000, cfg);

        // Valid within +30s skew
        let step = totp.verify_code(code, 1_765_800_029, None, cfg)?;
        // Immediate replay of the exact same step must fail
        assert_eq!(
            totp.verify_code(code, 1_765_800_029, Some(step), cfg),
            Err(ClefError::TotpReplayDetected)
        );
        // Outside skew window fails
        assert_eq!(
            totp.verify_code(code, 1_765_800_120, None, cfg),
            Err(ClefError::InvalidTotpCode)
        );
        Ok(())
    }
}
