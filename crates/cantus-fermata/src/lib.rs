//! `cantus-fermata` — End-to-end encrypted envelope standard and isolated Layer 0
//! cryptographic primitive boundary.
//!
//! # Architecture
//! * `prim` *(crate-private)* — Isolated Layer 0 cryptographic primitives (the only module
//!   importing external crypto crates).
//! * [`keys`] — Strongly-typed keys (`UserMasterKey`, per-app `AppKey`, versioned `EpochKey`,
//!   per-record `RecordDek`, `SigningKeyPair`, and hybrid `X25519 + ML-KEM-768` `HybridKeyPair`).
//! * [`envelope`] — Canonical `Fermata` binary `Vault` envelope with AAD context binding,
//!   bucket padding, and multi-recipient wrapping. The Vault reader rejects Stream messages.
//! * [`stream`] provides [`StreamSession`] even with the `stream` feature disabled.
//!   The Cantus format makes no claim of MLS (RFC 9420) interoperability.
//! * [`recovery`] — Checksummed Crockford Base32 Personal Recovery Kits and `Argon2id` password wrapping.

pub mod channel;
pub mod envelope;
pub mod error;
pub mod keys;
pub mod opaque;
pub mod padding;
pub(crate) mod prim;
pub mod recovery;
pub mod stream;

pub use cantus_tonic::{OctaveId, OpusId, RecordId, SecretBytes};
pub use channel::{
    CHANNEL_PROTOCOL_VERSION, ChannelInitiator, ChannelResponder, ChannelRole, TransportSession,
};
pub use envelope::{
    EnvelopeContext, EnvelopeHeader, RecipientSlotSummary, VaultEnvelope, VaultRecipient,
};
pub use error::FermataError;
pub use keys::{
    AppKey, EpochKey, HybridKeyPair, HybridPublicKey, KeyId, RecordDek, SigningKeyPair,
    UserMasterKey, VerifyingKey,
};
pub use opaque::{
    OPAQUE_MASKED_RESPONSE_LEN, OpaqueClientLogin, OpaqueClientRegistration, OpaqueLoginFinish,
    OpaqueLoginRequest, OpaqueLoginResponse, OpaqueRegistrationRecord, OpaqueRegistrationRequest,
    OpaqueRegistrationResponse, OpaqueServerLoginState, OpaqueServerSetup,
};
pub use padding::PaddingProfile;
pub use prim::Argon2Params;
pub use recovery::{
    RecoveryCode, RecoveryKit, unwrap_master_key_with_password, wrap_master_key_with_password,
    wrap_master_key_with_password_with_floor,
};
pub use stream::{
    DEFAULT_MAX_SKIP, STREAM_MESSAGE_VERSION, StreamCommit, StreamCommitKind, StreamEnvelopeHeader,
    StreamMember, StreamSession, WrappedStreamSecret,
};

/// Fills `dest` with cryptographically secure random bytes from the OS CSPRNG.
pub fn random_bytes(dest: &mut [u8]) -> Result<(), FermataError> {
    prim::random_bytes(dest)
}

/// Generates a random fixed-size byte array from the OS CSPRNG.
pub fn random_array<const N: usize>() -> Result<[u8; N], FermataError> {
    prim::random_array::<N>()
}

/// Computes a 32-byte `BLAKE3` cryptographic digest.
pub fn blake3_hash(data: &[u8]) -> [u8; 32] {
    prim::hash(data)
}

/// Computes a 32-byte keyed `BLAKE3` MAC.
pub fn blake3_keyed_hash(key: &[u8; 32], data: &[u8]) -> [u8; 32] {
    prim::keyed_hash(key, data)
}

/// Derives a domain-separated 32-byte subkey via `BLAKE3` `derive_key`.
pub fn kdf_derive_key(context: &str, key_material: &[u8]) -> [u8; 32] {
    prim::kdf_derive_key(context, key_material)
}

/// Derives a 32-byte key from a user password and 16-byte salt using `Argon2id` v19.
pub fn derive_password_key(
    password: &[u8],
    salt: &[u8; 16],
    params: Argon2Params,
) -> Result<SecretBytes, FermataError> {
    prim::pwhash_argon2id(password, salt, params)
}

/// Envelope format version supported by this crate.
pub const ENVELOPE_VERSION: u8 = 1;

/// Cryptographic operating mode encoded in every Fermata binary envelope header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum EnvelopeMode {
    /// Persistent vault mode using versioned Epoch Keys and per-record DEKs.
    Vault = 0x01,
    /// Group messages handled by [`StreamSession`].
    Stream = 0x02,
}

impl EnvelopeMode {
    /// Parses a wire mode byte into an [`EnvelopeMode`].
    pub const fn from_u8(byte: u8) -> Option<Self> {
        match byte {
            0x01 => Some(Self::Vault),
            0x02 => Some(Self::Stream),
            _ => None,
        }
    }
}

/// Cipher suite identifier for algorithm agility and post-quantum hybrid readiness.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u16)]
pub enum CipherSuite {
    /// `XChaCha20-Poly1305` AEAD + `X25519` + `ML-KEM-768` hybrid KEM + `BLAKE3`.
    XChaCha20Poly1305X25519MlKem768Blake3 = 0x0001,
}

impl CipherSuite {
    /// Parses a wire cipher suite identifier into a [`CipherSuite`].
    pub const fn from_u16(code: u16) -> Option<Self> {
        match code {
            0x0001 => Some(Self::XChaCha20Poly1305X25519MlKem768Blake3),
            _ => None,
        }
    }
}
