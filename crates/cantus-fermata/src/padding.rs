//! Metadata-hiding bucket padding for encrypted `Fermata` payloads.
//!
//! Plaintexts are prefixed with their 4-byte big-endian length and zero-padded up to the next
//! configured bucket multiple before AEAD encryption, concealing exact payload lengths from
//! untrusted storage relays.

use cantus_tonic::secret::zeroize_slice;

use crate::error::FermataError;

const LEN_PREFIX_BYTES: usize = 4;

/// Bucket padding strategy applied inside an AEAD ciphertext.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PaddingProfile {
    /// Pads payloads to multiples of 4096 bytes (recommended default for records & metadata).
    Bucket4K,
    /// Pads small payloads to multiples of 256 bytes (useful for tiny sync ops / presence frames).
    Bucket256,
    /// Pads to a custom non-zero bucket size in bytes.
    Custom(usize),
    /// Adds only the 4-byte length prefix with no extra zero padding.
    Exact,
}

impl PaddingProfile {
    const fn bucket_size(self) -> usize {
        match self {
            Self::Bucket4K => 4096,
            Self::Bucket256 => 256,
            Self::Custom(n) if n > 0 => n,
            Self::Custom(_) | Self::Exact => 1,
        }
    }
}

/// Applies length-prefixed bucket padding to `plaintext`.
pub fn pad(plaintext: &[u8], profile: PaddingProfile) -> Result<Vec<u8>, FermataError> {
    let pt_len = u32::try_from(plaintext.len()).map_err(|_| FermataError::InvalidEnvelope)?;
    let raw_len = LEN_PREFIX_BYTES
        .checked_add(plaintext.len())
        .ok_or(FermataError::InvalidEnvelope)?;

    let bucket = profile.bucket_size();
    let padded_len = if bucket <= 1 {
        raw_len
    } else {
        let rem = raw_len % bucket;
        if rem == 0 {
            raw_len
        } else {
            raw_len
                .checked_add(bucket - rem)
                .ok_or(FermataError::InvalidEnvelope)?
        }
    };

    let mut out = vec![0u8; padded_len];
    out[..LEN_PREFIX_BYTES].copy_from_slice(&pt_len.to_be_bytes());
    out[LEN_PREFIX_BYTES..raw_len].copy_from_slice(plaintext);
    Ok(out)
}

/// Validates and removes bucket padding from a decrypted plaintext buffer, zeroizing the input buffer.
pub fn unpad(mut padded: Vec<u8>) -> Result<Vec<u8>, FermataError> {
    if padded.len() < LEN_PREFIX_BYTES {
        zeroize_slice(&mut padded);
        return Err(FermataError::DecryptionFailed);
    }

    let len = u32::from_be_bytes([padded[0], padded[1], padded[2], padded[3]]) as usize;
    let end = match LEN_PREFIX_BYTES.checked_add(len) {
        Some(e) if e <= padded.len() => e,
        _ => {
            zeroize_slice(&mut padded);
            return Err(FermataError::DecryptionFailed);
        }
    };

    // Verify all trailing padding bytes are zero without short-circuiting.
    let mut non_zero: u8 = 0;
    for &b in &padded[end..] {
        non_zero |= b;
    }
    if non_zero != 0 {
        zeroize_slice(&mut padded);
        return Err(FermataError::DecryptionFailed);
    }

    let result = padded[LEN_PREFIX_BYTES..end].to_vec();
    zeroize_slice(&mut padded);
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bucket_4k_hides_exact_lengths() -> Result<(), FermataError> {
        let a = pad(b"short", PaddingProfile::Bucket4K)?;
        let b = pad(&vec![0x55; 3000], PaddingProfile::Bucket4K)?;
        assert_eq!(a.len(), 4096);
        assert_eq!(b.len(), 4096);
        assert_eq!(unpad(a)?, b"short");
        assert_eq!(unpad(b)?, vec![0x55; 3000]);
        Ok(())
    }

    #[test]
    fn rejects_non_zero_padding_tampering() -> Result<(), FermataError> {
        let mut padded = pad(b"hello", PaddingProfile::Bucket256)?;
        assert_eq!(padded.len(), 256);
        padded[200] = 1;
        assert_eq!(unpad(padded), Err(FermataError::DecryptionFailed));
        Ok(())
    }
}
