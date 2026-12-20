//! Structured error types for `cantus-fermata`.

use core::fmt;

use cantus_tonic::TonicError;

/// Errors returned by `cantus-fermata` cryptographic and envelope operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FermataError {
    /// Operating system CSPRNG failed to supply random bytes.
    RngFailed,
    /// Provided key or material had an invalid length or failed structural validation.
    InvalidKeyMaterial,
    /// Binary envelope frame was malformed or truncated.
    InvalidEnvelope,
    /// Envelope header carried an unsupported format version.
    UnsupportedVersion(u8),
    /// Envelope header carried an unsupported or unimplemented operating mode.
    UnsupportedMode(u8),
    /// Envelope header carried an unsupported cipher suite identifier.
    UnsupportedCipherSuite(u16),
    /// Authenticated encryption or key unwrapping failed (covers bad key, tampered data, or AAD mismatch).
    DecryptionFailed,
    /// No wrapped DEK slot in the envelope matched the supplied key.
    RecipientNotFound,
    /// At least one recipient is required to seal a Vault envelope.
    NoRecipients,
    /// Ed25519 signature verification failed.
    SignatureInvalid,
    /// Argon2id password key derivation failed.
    PasswordKdfFailed,
    /// Recovery kit string failed syntax or checksum verification.
    InvalidRecoveryKit,
    /// Authenticated transport handshake failed (malformed message, bad peer key, or tampered transcript).
    HandshakeFailed,
    /// Transport session sequence counter reached its safety limit.
    NonceExhausted,
    /// Underlying canonical codec error.
    Codec(TonicError),
}

impl From<TonicError> for FermataError {
    fn from(err: TonicError) -> Self {
        Self::Codec(err)
    }
}

impl fmt::Display for FermataError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RngFailed => f.write_str("operating system CSPRNG failed"),
            Self::InvalidKeyMaterial => f.write_str("invalid cryptographic key material"),
            Self::InvalidEnvelope => f.write_str("malformed Fermata envelope"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported Fermata envelope version {v}"),
            Self::UnsupportedMode(m) => write!(f, "unsupported Fermata envelope mode 0x{m:02x}"),
            Self::UnsupportedCipherSuite(s) => {
                write!(f, "unsupported Fermata cipher suite 0x{s:04x}")
            }
            Self::DecryptionFailed => f.write_str("envelope authentication or decryption failed"),
            Self::RecipientNotFound => {
                f.write_str("no matching recipient key slot in Fermata envelope")
            }
            Self::NoRecipients => {
                f.write_str("cannot seal a Fermata envelope with zero recipients")
            }
            Self::SignatureInvalid => f.write_str("signature verification failed"),
            Self::PasswordKdfFailed => f.write_str("Argon2id key derivation failed"),
            Self::InvalidRecoveryKit => f.write_str("invalid or corrupted recovery kit"),
            Self::HandshakeFailed => f.write_str("authenticated transport handshake failed"),
            Self::NonceExhausted => f.write_str("transport session nonce counter exhausted"),
            Self::Codec(err) => write!(f, "envelope codec error: {err}"),
        }
    }
}

impl std::error::Error for FermataError {}
