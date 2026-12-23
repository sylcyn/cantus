//! Core DDD entities and Value Objects for the `Opus -> Octave -> Group -> User` hierarchy.

use std::collections::BTreeMap;

use cantus_fermata::{HybridPublicKey, VerifyingKey, kdf_derive_key};
use cantus_tonic::codec::{WireDecoder, WireEncoder};
use cantus_tonic::{GroupId, OctaveId, OpusId, TonicError, UserId};

use crate::domain::token::IdentityClaims;
use crate::error::ClefError;

const USERNAME_LOOKUP_CTX: &str = "cantus.clef.v1.username-lookup";
const ATTR_TAG_TEXT: u8 = 0x01;
const ATTR_TAG_BOOL: u8 = 0x02;
const ATTR_TAG_INT: u8 = 0x03;
const ATTR_TAG_BYTES: u8 = 0x04;

/// Validated username Value Object (2..=64 printable non-whitespace characters).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Username(String);

impl Username {
    /// Parses and validates a username.
    pub fn parse(raw: &str) -> Result<Self, ClefError> {
        let trimmed = raw.trim();
        let len = trimmed.chars().count();
        if !(2..=64).contains(&len) || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
        {
            return Err(ClefError::InvalidUsername);
        }
        Ok(Self(trimmed.to_owned()))
    }

    /// Returns the display form of the username.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Computes a domain-separated lookup hash scoped to `opus_id`.
    ///
    /// Untrusted storage servers index users by this opaque hash rather than plaintext usernames.
    pub fn lookup_hash(&self, opus_id: OpusId) -> [u8; 32] {
        let normalized = self.0.to_lowercase();
        let mut buf = Vec::with_capacity(16 + normalized.len());
        buf.extend_from_slice(opus_id.as_bytes());
        buf.extend_from_slice(normalized.as_bytes());
        kdf_derive_key(USERNAME_LOOKUP_CTX, &buf)
    }
}

/// Largest encoded [`UserProfile`]. Keeps a registration within the size a relay accepts before
/// login. Store larger data, such as a photo, as an encrypted attachment.
pub const MAX_PROFILE_BYTES: usize = 128 * 1024;

/// Extensible typed value for optional user attributes (e.g., `email`, `phone`, `department`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AttributeValue {
    /// UTF-8 text attribute.
    Text(String),
    /// Boolean flag attribute.
    Bool(bool),
    /// Signed 64-bit integer attribute.
    Int(i64),
    /// Arbitrary binary attribute.
    Bytes(Vec<u8>),
}

/// Encrypted user profile containing the display username and arbitrary optional custom attributes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserProfile {
    /// Display username stored inside the user's encrypted `Fermata` envelope.
    pub username: String,
    /// Optional custom attributes (such as `email`, `display_name`, `department`).
    pub attributes: BTreeMap<String, AttributeValue>,
}

impl UserProfile {
    /// Creates a minimal profile with no optional attributes.
    pub fn new(username: &Username) -> Self {
        Self {
            username: username.as_str().to_owned(),
            attributes: BTreeMap::new(),
        }
    }

    /// Inserts or replaces an optional typed attribute (e.g., `"email"`).
    pub fn set_attribute(&mut self, key: impl Into<String>, value: AttributeValue) {
        self.attributes.insert(key.into(), value);
    }

    /// Fluent helper attaching an optional typed attribute to this profile.
    #[must_use]
    pub fn with_attr(mut self, key: impl Into<String>, value: AttributeValue) -> Self {
        self.set_attribute(key, value);
        self
    }

    /// Fluent helper attaching an optional `"email"` text attribute to this profile.
    #[must_use]
    pub fn with_email(self, email: impl Into<String>) -> Self {
        self.with_attr("email", AttributeValue::Text(email.into()))
    }

    /// Encodes the profile into canonical binary bytes ready for `Fermata` sealing.
    pub fn to_canonical_bytes(&self) -> Result<Vec<u8>, ClefError> {
        let count = u32::try_from(self.attributes.len())
            .map_err(|_| ClefError::Storage("too many attributes".to_owned()))?;
        let mut enc = WireEncoder::new();
        enc.write_u8(1); // profile schema version
        enc.write_str(&self.username)?;
        enc.write_array_header(count);
        for (k, v) in &self.attributes {
            enc.write_str(k)?;
            match v {
                AttributeValue::Text(s) => {
                    enc.write_u8(ATTR_TAG_TEXT);
                    enc.write_str(s)?;
                }
                AttributeValue::Bool(b) => {
                    enc.write_u8(ATTR_TAG_BOOL);
                    enc.write_bool(*b);
                }
                AttributeValue::Int(i) => {
                    enc.write_u8(ATTR_TAG_INT);
                    enc.write_u64(i.cast_unsigned());
                }
                AttributeValue::Bytes(bytes) => {
                    enc.write_u8(ATTR_TAG_BYTES);
                    enc.write_bytes(bytes)?;
                }
            }
        }
        let mut bytes = enc.finish();
        if bytes.len() > MAX_PROFILE_BYTES {
            let len = bytes.len();
            cantus_tonic::secret::zeroize_slice(&mut bytes);
            return Err(TonicError::PayloadTooLarge {
                len,
                max: MAX_PROFILE_BYTES,
            }
            .into());
        }
        Ok(bytes)
    }

    /// Decodes a canonical binary user profile.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, ClefError> {
        let mut dec = WireDecoder::new(bytes);
        let ver = dec.read_u8()?;
        if ver != 1 {
            return Err(ClefError::Storage(format!(
                "unsupported profile schema version {ver}"
            )));
        }
        let username = dec.read_str()?.to_owned();
        let count = dec.enter_array()? as usize;
        let mut attributes = BTreeMap::new();
        for _ in 0..count {
            let key = dec.read_str()?.to_owned();
            let val = match dec.read_u8()? {
                ATTR_TAG_TEXT => AttributeValue::Text(dec.read_str()?.to_owned()),
                ATTR_TAG_BOOL => AttributeValue::Bool(dec.read_bool()?),
                ATTR_TAG_INT => AttributeValue::Int(dec.read_u64()?.cast_signed()),
                ATTR_TAG_BYTES => AttributeValue::Bytes(dec.read_bytes()?.to_vec()),
                other => {
                    return Err(ClefError::Storage(format!(
                        "unknown attribute tag 0x{other:02x}"
                    )));
                }
            };
            attributes.insert(key, val);
        }
        dec.exit_array();
        dec.finish()?;
        Ok(Self {
            username,
            attributes,
        })
    }
}

/// Top-level `Opus` (organization: home or company) stored with blind encrypted metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpusRecord {
    /// Opaque 128-bit `Opus` identifier.
    pub opus_id: OpusId,
    /// `Ed25519` public key verifying signed `IdentityToken`s issued for this `Opus`.
    pub authority_verifying_key: VerifyingKey,
    /// Opaque `Fermata`-encrypted metadata (organization display name, settings).
    pub encrypted_metadata: Vec<u8>,
    /// Creation timestamp in Unix milliseconds.
    pub created_at_ms: u64,
}

/// `Octave` (tenant / location / branch) inside an `Opus`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OctaveRecord {
    /// Opaque 128-bit `Octave` identifier.
    pub octave_id: OctaveId,
    /// Owning `Opus` identifier.
    pub opus_id: OpusId,
    /// Optional hybrid post-quantum public key for enterprise **Octave Admin Escrow**.
    pub escrow_public_key: Option<HybridPublicKey>,
    /// Opaque `Fermata`-encrypted metadata (location name, policies).
    pub encrypted_metadata: Vec<u8>,
    /// Creation timestamp in Unix milliseconds.
    pub created_at_ms: u64,
}

/// `Group` within an `Opus`/`Octave`, tracked by its current cryptographic key epoch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupRecord {
    /// Opaque 128-bit `Group` identifier.
    pub group_id: GroupId,
    /// Owning `Opus` identifier.
    pub opus_id: OpusId,
    /// Owning `Octave` identifier.
    pub octave_id: OctaveId,
    /// `Ed25519` public key of the group's signing authority/admin for verifying roster updates.
    pub admin_verifying_key: VerifyingKey,
    /// Current monotonic cryptographic epoch number.
    pub current_epoch: u32,
    /// Opaque `Fermata`-encrypted metadata (human-readable group name).
    pub encrypted_metadata: Vec<u8>,
    /// Creation timestamp in Unix milliseconds.
    pub created_at_ms: u64,
}

/// Blind user identity record persisted in `ClefStore`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserRecord {
    /// Opaque 128-bit `User` identifier.
    pub user_id: UserId,
    /// Owning `Opus` identifier.
    pub opus_id: OpusId,
    /// Primary `Octave` identifier.
    pub octave_id: OctaveId,
    /// Blinded `BLAKE3` lookup hash of `(opus_id, lowercase_username)`.
    pub username_lookup_hash: [u8; 32],
    /// User's hybrid post-quantum public key (`X25519 + ML-KEM-768`) for receiving shared `EpochKey`s.
    pub encryption_public_key: HybridPublicKey,
    /// User's `Ed25519` verifying key for signing client assertions and admin roster updates.
    pub signing_verifying_key: VerifyingKey,
    /// `Fermata`-encrypted [`UserProfile`] (username + optional custom attributes).
    pub encrypted_profile: Vec<u8>,
    /// `UserMasterKey` wrapped under the user's Personal Recovery Kit.
    pub recovery_wrapped_umk: Vec<u8>,
    /// Whether login is administratively disabled.
    pub disabled: bool,
    /// Minimum `issued_at_ms` required for session tokens to remain valid (supports instant
    /// stateless device/session revocation without persisting server-side session tables).
    pub min_token_issued_at_ms: u64,
    /// Advances with every account or sign-in method change. Stores refuse a write based on an
    /// older one.
    pub revision: u64,
    /// Sessions, login challenges and tokens from an earlier generation have no online authority.
    pub session_generation: u64,
    /// Creation timestamp in Unix milliseconds.
    pub created_at_ms: u64,
}

impl UserRecord {
    /// Whether an unexpired token with these claims still has online authority.
    #[must_use]
    pub const fn accepts_session(&self, claims: &IdentityClaims) -> bool {
        !self.disabled
            && claims.issued_at_ms >= self.min_token_issued_at_ms
            && claims.session_generation == self.session_generation
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn username_validation_and_blinded_lookup_hash() -> Result<(), ClefError> {
        let u1 = Username::parse("Alice")?;
        let u2 = Username::parse("alice")?;
        assert_eq!(
            u1.lookup_hash(OpusId::DEFAULT),
            u2.lookup_hash(OpusId::DEFAULT)
        );
        assert_ne!(
            u1.lookup_hash(OpusId::DEFAULT),
            u1.lookup_hash(OpusId::from_bytes([0x99; 16]))
        );
        assert_eq!(Username::parse("a"), Err(ClefError::InvalidUsername));
        assert_eq!(Username::parse("bad name"), Err(ClefError::InvalidUsername));
        Ok(())
    }

    #[test]
    fn user_profile_canonical_roundtrip() -> Result<(), ClefError> {
        let u = Username::parse("alice")?;
        let mut profile = UserProfile::new(&u);
        profile.set_attribute(
            "email",
            AttributeValue::Text("alice@example.org".to_owned()),
        );
        profile.set_attribute("is_parent", AttributeValue::Bool(true));
        profile.set_attribute("badge_no", AttributeValue::Int(42));
        profile.set_attribute("avatar_hash", AttributeValue::Bytes(vec![1, 2, 3]));

        let bytes = profile.to_canonical_bytes()?;
        assert_eq!(UserProfile::from_canonical_bytes(&bytes)?, profile);

        profile.set_attribute("photo", AttributeValue::Bytes(vec![0; MAX_PROFILE_BYTES]));
        assert!(profile.to_canonical_bytes().is_err());
        Ok(())
    }
}
