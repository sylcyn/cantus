//! Strongly-typed cryptographic keys and domain-separated per-app HKDF key isolation.

use core::fmt;

use cantus_tonic::codec::WireEncoder;
use cantus_tonic::secret::zeroize_slice;
use cantus_tonic::{OctaveId, OpusId, SecretBytes};

use crate::error::FermataError;
use crate::prim::{
    self, ED25519_KEY_LEN, ED25519_SIG_LEN, MLKEM768_EK_LEN, MLKEM768_SEED_LEN, SYMMETRIC_KEY_LEN,
    X25519_KEY_LEN,
};

const APP_KEY_CONTEXT: &str = "cantus.fermata.v1.app-key-derivation";
const APP_KEY_ID_CONTEXT: &str = "cantus.fermata.v1.app-key-id";
const KEY_ID_CONTEXT: &str = "cantus.fermata.v1.key-fingerprint";

/// Deterministic 16-byte public fingerprint identifying a key inside an envelope header.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KeyId([u8; 16]);

impl KeyId {
    /// Creates a `KeyId` from raw 16 bytes.
    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    /// Returns the raw 16-byte representation.
    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }

    /// Computes a deterministic 16-byte key fingerprint over domain-separated public/key bytes.
    pub fn derive(domain_tag: &str, material: &[u8]) -> Self {
        let mut input = Vec::with_capacity(domain_tag.len() + 1 + material.len());
        input.extend_from_slice(domain_tag.as_bytes());
        input.push(0x00);
        input.extend_from_slice(material);
        let digest = prim::kdf_derive_key(KEY_ID_CONTEXT, &input);
        let mut out = [0u8; 16];
        out.copy_from_slice(&digest[..16]);
        Self(out)
    }
}

impl fmt::Debug for KeyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "KeyId({self})")
    }
}

impl fmt::Display for KeyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for b in self.0 {
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

fn secret_as_key32(secret: &SecretBytes) -> Result<[u8; SYMMETRIC_KEY_LEN], FermataError> {
    secret
        .as_slice()
        .try_into()
        .map_err(|_| FermataError::InvalidKeyMaterial)
}

/// Root 256-bit `UserMasterKey` held exclusively inside the identity vault (`Clef`).
///
/// Applications never receive this key directly; instead `Clef` derives isolated [`AppKey`]s.
pub struct UserMasterKey {
    secret: SecretBytes,
}

impl UserMasterKey {
    /// Generates a fresh 256-bit `UserMasterKey` from the OS CSPRNG.
    pub fn generate() -> Result<Self, FermataError> {
        let mut raw = prim::random_array::<SYMMETRIC_KEY_LEN>()?;
        let secret = SecretBytes::from_vec(raw.to_vec());
        zeroize_slice(&mut raw);
        Ok(Self { secret })
    }

    /// Reconstructs a `UserMasterKey` from raw 32 bytes.
    pub fn from_bytes(secret: SecretBytes) -> Result<Self, FermataError> {
        if secret.len() != SYMMETRIC_KEY_LEN {
            return Err(FermataError::InvalidKeyMaterial);
        }
        Ok(Self { secret })
    }

    /// Exposes the raw 32-byte key material for vault wrapping operations.
    pub fn as_bytes(&self) -> &[u8] {
        self.secret.as_slice()
    }

    /// Derives an application-isolated symmetric key scoped strictly to `(opus_id, octave_id, app_id)`.
    ///
    /// Compromising the key for one application (e.g., `"todo"`) reveals nothing about another
    /// application (e.g., `"contacts"`) or another `Octave`.
    pub fn derive_app_key(
        &self,
        opus_id: OpusId,
        octave_id: OctaveId,
        app_id: &str,
    ) -> Result<AppKey, FermataError> {
        let mut enc = WireEncoder::new();
        enc.write_id16(opus_id.as_bytes());
        enc.write_id16(octave_id.as_bytes());
        enc.write_str(app_id)?;
        enc.write_bytes(self.secret.as_slice())?;
        let mut material = enc.finish();

        let derived = prim::WipeOnDrop(prim::kdf_derive_key(APP_KEY_CONTEXT, &material));
        let id_digest = prim::kdf_derive_key(APP_KEY_ID_CONTEXT, &material);
        cantus_tonic::secret::zeroize_slice(&mut material);

        let mut id_bytes = [0u8; 16];
        id_bytes.copy_from_slice(&id_digest[..16]);
        let key_id = KeyId::from_bytes(id_bytes);
        Ok(AppKey {
            key_id,
            opus_id,
            octave_id,
            secret: SecretBytes::from_vec(derived.0.to_vec()),
        })
    }
}

impl fmt::Debug for UserMasterKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("UserMasterKey([REDACTED])")
    }
}

/// Application-isolated 256-bit key derived from a [`UserMasterKey`].
pub struct AppKey {
    key_id: KeyId,
    opus_id: OpusId,
    octave_id: OctaveId,
    secret: SecretBytes,
}

impl AppKey {
    /// Returns the deterministic fingerprint of this key.
    pub const fn key_id(&self) -> KeyId {
        self.key_id
    }

    /// Returns the `OpusId` this key is scoped to.
    pub const fn opus_id(&self) -> OpusId {
        self.opus_id
    }

    /// Returns the `OctaveId` this key is scoped to.
    pub const fn octave_id(&self) -> OctaveId {
        self.octave_id
    }

    /// Reconstructs an [`AppKey`] from its scoped metadata and 32-byte secret material
    /// (used for authenticated local IPC app-session handoff).
    pub fn from_bytes(
        key_id: KeyId,
        opus_id: OpusId,
        octave_id: OctaveId,
        secret: SecretBytes,
    ) -> Result<Self, FermataError> {
        if secret.len() != SYMMETRIC_KEY_LEN {
            return Err(FermataError::InvalidKeyMaterial);
        }
        Ok(Self {
            key_id,
            opus_id,
            octave_id,
            secret,
        })
    }

    /// Exposes the raw 32-byte key material solely for authenticated encrypted IPC handoff.
    pub fn as_bytes(&self) -> &[u8] {
        self.secret.as_slice()
    }

    /// Converts this `AppKey` view into an `EpochKey` (epoch 0) for sealing single-user app records.
    pub fn as_epoch_key(&self) -> Result<EpochKey, FermataError> {
        Ok(EpochKey {
            key_id: self.key_id,
            epoch: 0,
            secret: SecretBytes::from_vec(self.secret.as_slice().to_vec()),
        })
    }
}

impl fmt::Debug for AppKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AppKey")
            .field("key_id", &self.key_id)
            .field("opus_id", &self.opus_id)
            .field("octave_id", &self.octave_id)
            .finish_non_exhaustive()
    }
}

/// Versioned symmetric key for an `Octave` or `Group`, supporting epoch rotation on revocation.
pub struct EpochKey {
    key_id: KeyId,
    epoch: u32,
    secret: SecretBytes,
}

impl EpochKey {
    /// Generates a fresh 256-bit `EpochKey` at the given `epoch` number with an independent
    /// random 128-bit [`KeyId`].
    pub fn generate(epoch: u32) -> Result<Self, FermataError> {
        let mut raw = prim::random_array::<SYMMETRIC_KEY_LEN>()?;
        let key_id = KeyId::from_bytes(prim::random_array::<16>()?);
        let secret = SecretBytes::from_vec(raw.to_vec());
        zeroize_slice(&mut raw);
        Ok(Self {
            key_id,
            epoch,
            secret,
        })
    }

    /// Reconstructs an `EpochKey` from raw bytes and an explicit epoch number.
    pub fn from_bytes(
        key_id: KeyId,
        epoch: u32,
        secret: SecretBytes,
    ) -> Result<Self, FermataError> {
        if secret.len() != SYMMETRIC_KEY_LEN {
            return Err(FermataError::InvalidKeyMaterial);
        }
        Ok(Self {
            key_id,
            epoch,
            secret,
        })
    }

    /// Returns the public fingerprint identifying this epoch key.
    pub const fn key_id(&self) -> KeyId {
        self.key_id
    }

    /// Returns the monotonic epoch number.
    pub const fn epoch(&self) -> u32 {
        self.epoch
    }

    /// Returns raw key bytes for encrypted transport/wrapping into `Clef` rosters.
    pub fn as_bytes(&self) -> &[u8] {
        self.secret.as_slice()
    }

    pub(crate) fn raw_key(&self) -> Result<[u8; SYMMETRIC_KEY_LEN], FermataError> {
        secret_as_key32(&self.secret)
    }
}

impl fmt::Debug for EpochKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EpochKey")
            .field("key_id", &self.key_id)
            .field("epoch", &self.epoch)
            .finish_non_exhaustive()
    }
}

/// Random per-record 256-bit Data Encryption Key (DEK).
///
/// Destroying all wrapped copies of a record's DEK cryptographically shreds the record.
pub struct RecordDek {
    secret: SecretBytes,
}

impl RecordDek {
    /// Generates a fresh random 256-bit DEK.
    pub fn generate() -> Result<Self, FermataError> {
        let mut raw = prim::random_array::<SYMMETRIC_KEY_LEN>()?;
        let secret = SecretBytes::from_vec(raw.to_vec());
        zeroize_slice(&mut raw);
        Ok(Self { secret })
    }

    /// Wraps raw 32-byte key material as a `RecordDek`.
    pub fn from_bytes(secret: SecretBytes) -> Result<Self, FermataError> {
        if secret.len() != SYMMETRIC_KEY_LEN {
            return Err(FermataError::InvalidKeyMaterial);
        }
        Ok(Self { secret })
    }

    pub(crate) fn raw_key(&self) -> Result<[u8; SYMMETRIC_KEY_LEN], FermataError> {
        secret_as_key32(&self.secret)
    }
}

impl fmt::Debug for RecordDek {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RecordDek([REDACTED])")
    }
}

/// Public `Ed25519` verifying key used to verify `IdentityToken`s and Admin roster updates.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct VerifyingKey {
    bytes: [u8; ED25519_KEY_LEN],
}

impl VerifyingKey {
    /// Constructs a `VerifyingKey` from its 32-byte representation.
    pub const fn from_bytes(bytes: [u8; ED25519_KEY_LEN]) -> Self {
        Self { bytes }
    }

    /// Returns the raw 32-byte public key.
    pub const fn as_bytes(&self) -> &[u8; ED25519_KEY_LEN] {
        &self.bytes
    }

    /// Computes this key's deterministic 16-byte [`KeyId`].
    pub fn key_id(&self) -> KeyId {
        KeyId::derive("ed25519-vk", &self.bytes)
    }

    /// Verifies a 64-byte `Ed25519` signature over `message`.
    pub fn verify(
        &self,
        message: &[u8],
        signature: &[u8; ED25519_SIG_LEN],
    ) -> Result<(), FermataError> {
        prim::ed25519_verify(&self.bytes, message, signature)
    }
}

impl fmt::Debug for VerifyingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifyingKey")
            .field("key_id", &self.key_id())
            .finish()
    }
}

/// `Ed25519` signing keypair held client-side for signing tokens, group rosters, and policies.
pub struct SigningKeyPair {
    seed: SecretBytes,
    public: VerifyingKey,
}

impl SigningKeyPair {
    /// Generates a new random `Ed25519` signing keypair.
    pub fn generate() -> Result<Self, FermataError> {
        let (seed, pk) = prim::ed25519_keygen()?;
        Ok(Self {
            seed,
            public: VerifyingKey::from_bytes(pk),
        })
    }

    /// Restores a signing keypair from a 32-byte seed.
    pub fn from_seed(seed: SecretBytes) -> Result<Self, FermataError> {
        let pk = prim::ed25519_public_from_seed(seed.as_slice())?;
        Ok(Self {
            seed,
            public: VerifyingKey::from_bytes(pk),
        })
    }

    /// Returns the corresponding public verifying key.
    pub const fn verifying_key(&self) -> VerifyingKey {
        self.public
    }

    /// Returns the raw 32-byte `Ed25519` private seed solely for sealed key-bundle persistence.
    pub fn seed_bytes(&self) -> &[u8] {
        self.seed.as_slice()
    }

    /// Signs `message` deterministically.
    pub fn sign(&self, message: &[u8]) -> Result<[u8; ED25519_SIG_LEN], FermataError> {
        prim::ed25519_sign(self.seed.as_slice(), message)
    }
}

impl fmt::Debug for SigningKeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SigningKeyPair")
            .field("key_id", &self.public.key_id())
            .finish_non_exhaustive()
    }
}

/// Public hybrid post-quantum encapsulation key (`X25519` + `ML-KEM-768`).
///
/// Used to asymmetrically wrap DEKs or `EpochKey`s for group members and Octave Admin Escrow keys.
#[derive(Clone, PartialEq, Eq)]
pub struct HybridPublicKey {
    x25519_pk: [u8; X25519_KEY_LEN],
    mlkem_ek: Vec<u8>,
    key_id: KeyId,
}

impl HybridPublicKey {
    /// Constructs and validates a `HybridPublicKey` from its `X25519` (32 B) and `ML-KEM-768` (1184 B) parts.
    pub fn from_parts(
        x25519_pk: [u8; X25519_KEY_LEN],
        mlkem_ek: Vec<u8>,
    ) -> Result<Self, FermataError> {
        if mlkem_ek.len() != MLKEM768_EK_LEN {
            return Err(FermataError::InvalidKeyMaterial);
        }
        prim::mlkem768_validate_ek(&mlkem_ek)?;

        let mut combined = Vec::with_capacity(X25519_KEY_LEN + MLKEM768_EK_LEN);
        combined.extend_from_slice(&x25519_pk);
        combined.extend_from_slice(&mlkem_ek);
        let key_id = KeyId::derive("hybrid-pq-pk", &combined);

        Ok(Self {
            x25519_pk,
            mlkem_ek,
            key_id,
        })
    }

    /// Returns the deterministic 16-byte key fingerprint.
    pub const fn key_id(&self) -> KeyId {
        self.key_id
    }

    /// Returns the 32-byte `X25519` public key.
    pub const fn x25519_bytes(&self) -> &[u8; X25519_KEY_LEN] {
        &self.x25519_pk
    }

    /// Returns the 1184-byte `ML-KEM-768` encapsulation key.
    pub fn mlkem_bytes(&self) -> &[u8] {
        &self.mlkem_ek
    }
}

impl fmt::Debug for HybridPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HybridPublicKey")
            .field("key_id", &self.key_id)
            .finish_non_exhaustive()
    }
}

/// Private hybrid post-quantum keypair (`X25519` 32 B secret + `ML-KEM-768` 64 B FIPS 203 seed).
pub struct HybridKeyPair {
    x25519_sk: SecretBytes,
    mlkem_seed: SecretBytes,
    public: HybridPublicKey,
}

impl HybridKeyPair {
    /// Generates a fresh hybrid `X25519 + ML-KEM-768` keypair.
    pub fn generate() -> Result<Self, FermataError> {
        let (x25519_secret, x25519_public) = prim::x25519_keygen()?;
        let (mlkem_seed, mlkem_ek) = prim::mlkem768_keygen()?;
        let public = HybridPublicKey::from_parts(x25519_public, mlkem_ek)?;
        Ok(Self {
            x25519_sk: x25519_secret,
            mlkem_seed,
            public,
        })
    }

    /// Restores a `HybridKeyPair` from stored private seeds and public key components.
    pub fn from_parts(
        x25519_sk: SecretBytes,
        mlkem_seed: SecretBytes,
        public: HybridPublicKey,
    ) -> Result<Self, FermataError> {
        if x25519_sk.len() != X25519_KEY_LEN || mlkem_seed.len() != MLKEM768_SEED_LEN {
            return Err(FermataError::InvalidKeyMaterial);
        }
        Ok(Self {
            x25519_sk,
            mlkem_seed,
            public,
        })
    }

    /// Returns the corresponding public key.
    pub const fn public_key(&self) -> &HybridPublicKey {
        &self.public
    }

    /// Returns the deterministic 16-byte key fingerprint.
    pub const fn key_id(&self) -> KeyId {
        self.public.key_id
    }

    pub(crate) fn x25519_sk(&self) -> &[u8] {
        self.x25519_sk.as_slice()
    }

    pub(crate) fn mlkem_seed(&self) -> &[u8] {
        self.mlkem_seed.as_slice()
    }
}

impl fmt::Debug for HybridKeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HybridKeyPair")
            .field("key_id", &self.public.key_id)
            .finish_non_exhaustive()
    }
}
