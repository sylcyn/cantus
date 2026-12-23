//! Offline-verifiable `Ed25519`-signed `IdentityToken`.
//!
//! Applications verify identity, `Opus`/`Octave` scope, group memberships, and expiration
//! locally in microseconds with zero network calls.

use cantus_fermata::{KeyId, SigningKeyPair, VerifyingKey};
use cantus_tonic::codec::{WireDecoder, WireEncoder};
use cantus_tonic::{GroupId, OctaveId, OpusId, UserId};

use crate::error::ClefError;

const TOKEN_MAGIC: &[u8; 4] = b"CLFT";
const TOKEN_VERSION: u8 = 3;

/// Maximum permitted future clock skew on `IdentityClaims::issued_at_ms` (5 minutes).
pub const MAX_TOKEN_CLOCK_SKEW_MS: u64 = 5 * 60 * 1_000;

/// Most groups one identity token can name; group membership is capped here so every member
/// can still be issued a token.
pub const MAX_TOKEN_GROUPS: usize = 1024;

/// Authenticated claims embedded inside an offline-verifiable [`IdentityToken`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentityClaims {
    /// Unique 16-byte token identifier.
    pub token_id: [u8; 16],
    /// Authenticated user identifier.
    pub user_id: UserId,
    /// Owning `Opus` identifier.
    pub opus_id: OpusId,
    /// Active `Octave` identifier.
    pub octave_id: OctaveId,
    /// Verified group memberships for coarse authorization without `cantus-keysig`.
    pub groups: Vec<GroupId>,
    /// Token issuance timestamp in Unix milliseconds.
    pub issued_at_ms: u64,
    /// Token expiration timestamp in Unix milliseconds.
    pub expires_at_ms: u64,
    /// Account session generation this sign-in belongs to. The issuer refuses older ones.
    pub session_generation: u64,
    /// Optional target service/app audience (e.g., `Some("cantus-echo")` or `Some("app:todo")`)
    /// bound into the `Ed25519` signature to prevent cross-service token replay.
    pub audience: Option<String>,
}

impl IdentityClaims {
    /// Returns `true` if `group_id` is included in this token's verified group list.
    pub fn in_group(&self, group_id: GroupId) -> bool {
        self.groups.contains(&group_id)
    }

    fn encode_canonical(&self) -> Result<Vec<u8>, ClefError> {
        let group_count = u32::try_from(self.groups.len()).map_err(|_| ClefError::TokenInvalid)?;
        let mut enc = WireEncoder::with_capacity(144 + self.groups.len() * 17);
        enc.write_bytes(TOKEN_MAGIC)?;
        enc.write_u8(TOKEN_VERSION);
        enc.write_bytes(&self.token_id)?;
        enc.write_id16(self.user_id.as_bytes());
        enc.write_id16(self.opus_id.as_bytes());
        enc.write_id16(self.octave_id.as_bytes());
        enc.write_array_header(group_count);
        for g in &self.groups {
            enc.write_id16(g.as_bytes());
        }
        enc.write_u64(self.issued_at_ms);
        enc.write_u64(self.expires_at_ms);
        enc.write_u64(self.session_generation);
        enc.write_bool(self.audience.is_some());
        if let Some(ref aud) = self.audience {
            enc.write_str(aud)?;
        }
        Ok(enc.finish())
    }

    fn decode_canonical(bytes: &[u8]) -> Result<Self, ClefError> {
        let mut dec = WireDecoder::new(bytes);
        if dec.read_bytes()? != TOKEN_MAGIC {
            return Err(ClefError::TokenInvalid);
        }
        if dec.read_u8()? != TOKEN_VERSION {
            return Err(ClefError::TokenInvalid);
        }
        let token_id: [u8; 16] = dec
            .read_bytes()?
            .try_into()
            .map_err(|_| ClefError::TokenInvalid)?;
        let user_id = UserId::from_bytes(dec.read_id16()?);
        let opus_id = OpusId::from_bytes(dec.read_id16()?);
        let octave_id = OctaveId::from_bytes(dec.read_id16()?);
        let group_count = dec.enter_array()? as usize;
        if group_count > MAX_TOKEN_GROUPS {
            return Err(ClefError::TokenInvalid);
        }
        let mut groups = Vec::with_capacity(group_count);
        for _ in 0..group_count {
            groups.push(GroupId::from_bytes(dec.read_id16()?));
        }
        dec.exit_array();
        let issued_at_ms = dec.read_u64()?;
        let expires_at_ms = dec.read_u64()?;
        let session_generation = dec.read_u64()?;
        let audience = if dec.read_bool()? {
            Some(dec.read_str()?.to_owned())
        } else {
            None
        };
        dec.finish()?;

        Ok(Self {
            token_id,
            user_id,
            opus_id,
            octave_id,
            groups,
            issued_at_ms,
            expires_at_ms,
            session_generation,
            audience,
        })
    }
}

/// Signed, stateless, offline-verifiable authentication token issued by `Clef`.
///
/// Whoever holds the signature can present the token, so `Debug` leaves it out.
#[derive(Clone, PartialEq, Eq)]
pub struct IdentityToken {
    /// Verified identity and group claims.
    pub claims: IdentityClaims,
    /// Fingerprint of the `Opus` signing key that issued this token.
    pub issuer_key_id: KeyId,
    /// `Ed25519` signature over the canonical claim bytes.
    pub signature: [u8; 64],
}

impl std::fmt::Debug for IdentityToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IdentityToken")
            .field("claims", &self.claims)
            .field("issuer_key_id", &self.issuer_key_id)
            .finish_non_exhaustive()
    }
}

impl IdentityToken {
    /// Signs `claims` with the `Opus` authority's `Ed25519` signing keypair.
    pub fn sign(claims: IdentityClaims, authority: &SigningKeyPair) -> Result<Self, ClefError> {
        let payload = claims.encode_canonical()?;
        let signature = authority.sign(&payload)?;
        Ok(Self {
            claims,
            issuer_key_id: authority.verifying_key().key_id(),
            signature,
        })
    }

    /// Verifies the token's `Ed25519` signature, future-`iat` clock skew bound, and expiration
    /// strictly offline.
    pub fn verify(&self, authority_vk: &VerifyingKey, now_ms: u64) -> Result<(), ClefError> {
        if self.issuer_key_id != authority_vk.key_id() {
            return Err(ClefError::TokenInvalid);
        }
        let payload = self.claims.encode_canonical()?;
        authority_vk
            .verify(&payload, &self.signature)
            .map_err(|_| ClefError::TokenInvalid)?;
        if self.claims.issued_at_ms >= self.claims.expires_at_ms {
            return Err(ClefError::TokenInvalid);
        }
        if self.claims.issued_at_ms > now_ms.saturating_add(MAX_TOKEN_CLOCK_SKEW_MS) {
            return Err(ClefError::TokenInvalid);
        }
        if now_ms >= self.claims.expires_at_ms {
            return Err(ClefError::TokenExpired);
        }
        Ok(())
    }

    /// Verifies the token offline AND enforces exact `(opus_id, octave_id)` tenant scope.
    pub fn verify_for_scope(
        &self,
        authority_vk: &VerifyingKey,
        expected_opus: OpusId,
        expected_octave: OctaveId,
        now_ms: u64,
    ) -> Result<(), ClefError> {
        self.verify(authority_vk, now_ms)?;
        if self.claims.opus_id != expected_opus || self.claims.octave_id != expected_octave {
            return Err(ClefError::Unauthorized);
        }
        Ok(())
    }

    /// Verifies the token offline AND requires an exact matching `audience` claim.
    pub fn verify_audience(
        &self,
        authority_vk: &VerifyingKey,
        expected_audience: &str,
        now_ms: u64,
    ) -> Result<(), ClefError> {
        self.verify(authority_vk, now_ms)?;
        if self.claims.audience.as_deref() != Some(expected_audience) {
            return Err(ClefError::Unauthorized);
        }
        Ok(())
    }

    /// Verifies the token offline AND enforces exact `(opus_id, octave_id, audience)` binding.
    pub fn verify_for_scope_and_audience(
        &self,
        authority_vk: &VerifyingKey,
        expected_opus: OpusId,
        expected_octave: OctaveId,
        expected_audience: &str,
        now_ms: u64,
    ) -> Result<(), ClefError> {
        self.verify_for_scope(authority_vk, expected_opus, expected_octave, now_ms)?;
        if self.claims.audience.as_deref() != Some(expected_audience) {
            return Err(ClefError::Unauthorized);
        }
        Ok(())
    }

    /// Convenience helper for simple apps that only require coarse group membership checks.
    pub fn in_group(&self, group_id: GroupId) -> bool {
        self.claims.in_group(group_id)
    }

    /// Encodes the signed token into a canonical binary frame for IPC or network transport.
    pub fn to_bytes(&self) -> Result<Vec<u8>, ClefError> {
        let claims_bytes = self.claims.encode_canonical()?;
        let mut enc = WireEncoder::with_capacity(claims_bytes.len() + 96);
        enc.write_bytes(&claims_bytes)?;
        enc.write_id16(self.issuer_key_id.as_bytes());
        enc.write_bytes(&self.signature)?;
        Ok(enc.finish())
    }

    /// Decodes a signed token from canonical binary bytes (caller must still invoke [`Self::verify`]).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ClefError> {
        let mut dec = WireDecoder::new(bytes);
        let claims_bytes = dec.read_bytes()?;
        let issuer_key_id = KeyId::from_bytes(dec.read_id16()?);
        let signature: [u8; 64] = dec
            .read_bytes()?
            .try_into()
            .map_err(|_| ClefError::TokenInvalid)?;
        dec.finish()?;

        let claims = IdentityClaims::decode_canonical(claims_bytes)?;
        Ok(Self {
            claims,
            issuer_key_id,
            signature,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn offline_token_sign_verify_and_expiry() -> Result<(), ClefError> {
        let authority = SigningKeyPair::generate()?;
        let admins = GroupId::from_bytes([0xaa; 16]);
        let billing = GroupId::from_bytes([0xbb; 16]);

        let claims = IdentityClaims {
            token_id: [0x01; 16],
            user_id: UserId::from_bytes([0x02; 16]),
            opus_id: OpusId::DEFAULT,
            octave_id: OctaveId::DEFAULT,
            groups: vec![admins],
            issued_at_ms: 1_000,
            expires_at_ms: 5_000,
            session_generation: 7,
            audience: Some("cantus-echo".to_owned()),
        };

        let token = IdentityToken::sign(claims, &authority)?;
        let shown = format!("{token:?}");
        assert!(!shown.contains("signature") && !shown.contains(&format!("{:?}", token.signature)));
        let wire = token.to_bytes()?;
        let decoded = IdentityToken::from_bytes(&wire)?;

        decoded.verify(&authority.verifying_key(), 2_500)?;
        decoded.verify_for_scope_and_audience(
            &authority.verifying_key(),
            OpusId::DEFAULT,
            OctaveId::DEFAULT,
            "cantus-echo",
            2_500,
        )?;
        assert_eq!(
            decoded.verify_audience(&authority.verifying_key(), "other-service", 2_500),
            Err(ClefError::Unauthorized)
        );
        assert!(decoded.in_group(admins));
        assert!(!decoded.in_group(billing));

        // Expired token is rejected
        assert_eq!(
            decoded.verify(&authority.verifying_key(), 5_000),
            Err(ClefError::TokenExpired)
        );

        // Future-iat beyond clock skew bound is rejected
        let future_tok = IdentityToken::sign(
            IdentityClaims {
                token_id: [0x09; 16],
                user_id: UserId::from_bytes([0x02; 16]),
                opus_id: OpusId::DEFAULT,
                octave_id: OctaveId::DEFAULT,
                groups: vec![admins],
                issued_at_ms: 10_000_000,
                expires_at_ms: 20_000_000,
                session_generation: 0,
                audience: None,
            },
            &authority,
        )?;
        assert_eq!(
            future_tok.verify(&authority.verifying_key(), 2_500),
            Err(ClefError::TokenInvalid)
        );

        // Tampered group list fails signature verification
        let mut forged = decoded;
        forged.claims.groups.push(billing);
        assert_eq!(
            forged.verify(&authority.verifying_key(), 2_500),
            Err(ClefError::TokenInvalid)
        );
        Ok(())
    }
}
