//! `cantus-fermata` — End-to-end encrypted envelope standard and isolated Layer 0
//! cryptographic primitive boundary.

pub use cantus_core::{OctaveId, OpusId, RecordId, SecretBytes};

/// Envelope format version supported by this crate.
pub const ENVELOPE_VERSION: u8 = 1;

/// Cryptographic operating mode encoded in every Fermata binary envelope header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum EnvelopeMode {
    /// Persistent vault mode using versioned Epoch Keys and per-record DEKs.
    Vault = 0x01,
    /// Reserved streaming/ratcheting mode for future MLS (RFC 9420) messaging support.
    Stream = 0x02,
}

/// Cipher suite identifier for algorithm agility and post-quantum hybrid readiness.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u16)]
pub enum CipherSuite {
    /// ChaCha20-Poly1305 AEAD + X25519 + ML-KEM-768 hybrid KEM + BLAKE3.
    ChaCha20Poly1305X25519MlKem768Blake3 = 0x0001,
}
