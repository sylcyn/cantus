//! Client-signed, hash-chained Group/Octave Key Roster events.
//!
//! Every membership change and cryptographic epoch rotation is signed by the Group Admin's
//! `Ed25519` key and hash-chained via `BLAKE3`. Clients verify the entire chain before trusting
//! any membership update, preventing a hostile cloud server from silently injecting ghost keys.

use std::collections::BTreeSet;

use cantus_fermata::{
    EnvelopeContext, EpochKey, HybridKeyPair, HybridPublicKey, KeyId, PaddingProfile,
    SigningKeyPair, VaultEnvelope, VaultRecipient, VerifyingKey, blake3_hash,
};
use cantus_tonic::codec::WireEncoder;
use cantus_tonic::{GroupId, OctaveId, OpusId, RecordId, SecretBytes, UserId};

use crate::error::ClefError;

const ROSTER_EVENT_DOMAIN: &[u8] = b"cantus.clef.v1.roster-event";
const KIND_GROUP_CREATED: u8 = 0x01;
const KIND_MEMBER_ADDED: u8 = 0x02;
const KIND_MEMBER_REVOKED_ROTATED: u8 = 0x03;

/// Wrapped `EpochKey` addressed to a single recipient (`User` or `Octave` Admin Escrow).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WrappedEpochGrant {
    /// Target user identifier (or nil `UserId` when addressed to the Octave Admin Escrow key).
    pub recipient_user_id: UserId,
    /// `KeyId` of the [`EpochKey`] wrapped inside `fermata_envelope`.
    pub epoch_key_id: KeyId,
    /// Epoch number of the wrapped key.
    pub epoch: u32,
    /// `Fermata` Hybrid PQ envelope containing `(epoch_key_id || epoch || 32-byte secret)`.
    pub fermata_envelope: Vec<u8>,
}

/// Domain event payload inside a [`SignedRosterEvent`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RosterEventKind {
    /// Initial group creation with epoch `1` grants for founding members (and optional escrow).
    GroupCreated {
        /// Starting epoch number (typically `1`).
        initial_epoch: u32,
        /// Wrapped initial epoch keys.
        grants: Vec<WrappedEpochGrant>,
    },
    /// Adds a user and grants them the current epoch key wrapped to their `HybridPublicKey`.
    MemberAdded {
        /// Newly added user.
        user_id: UserId,
        /// Active epoch granted to the member.
        epoch: u32,
        /// Wrapped epoch key grant.
        grant: WrappedEpochGrant,
    },
    /// Revokes a member and rotates the group to `new_epoch`, re-wrapping only for remaining members.
    MemberRevokedAndRotated {
        /// Removed user who receives no grant for `new_epoch`.
        revoked_user_id: UserId,
        /// Monotonically incremented epoch number.
        new_epoch: u32,
        /// Fresh epoch key grants for all remaining members (and optional Octave Admin Escrow).
        grants: Vec<WrappedEpochGrant>,
    },
}

/// Immutable, Admin-signed, `BLAKE3` hash-chained roster event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedRosterEvent {
    /// Target group identifier.
    pub group_id: GroupId,
    /// Owning `Opus` identifier.
    pub opus_id: OpusId,
    /// Owning `Octave` identifier.
    pub octave_id: OctaveId,
    /// Strictly sequential 1-based event index (`1, 2, 3, ...`).
    pub seq: u64,
    /// `BLAKE3` hash of the previous canonical event (`[0u8; 32]` for `seq == 1`).
    pub prev_hash: [u8; 32],
    /// Admin user who authored this change.
    pub actor_user_id: UserId,
    /// Event creation timestamp in Unix milliseconds.
    pub timestamp_ms: u64,
    /// Domain event payload.
    pub kind: RosterEventKind,
    /// `Ed25519` signature by the group's Admin key over the canonical event bytes.
    pub signature: [u8; 64],
}

impl SignedRosterEvent {
    /// Creates and signs a new roster event chained to `prev_hash`.
    #[allow(clippy::too_many_arguments)]
    pub fn create_signed(
        group_id: GroupId,
        opus_id: OpusId,
        octave_id: OctaveId,
        seq: u64,
        prev_hash: [u8; 32],
        actor_user_id: UserId,
        timestamp_ms: u64,
        kind: RosterEventKind,
        admin_keypair: &SigningKeyPair,
    ) -> Result<Self, ClefError> {
        let mut event = Self {
            group_id,
            opus_id,
            octave_id,
            seq,
            prev_hash,
            actor_user_id,
            timestamp_ms,
            kind,
            signature: [0u8; 64],
        };
        let payload = event.canonical_signable_bytes()?;
        event.signature = admin_keypair.sign(&payload)?;
        Ok(event)
    }

    /// Computes the canonical `BLAKE3` hash of this signed event for chaining `seq + 1`.
    pub fn event_hash(&self) -> Result<[u8; 32], ClefError> {
        let mut bytes = self.canonical_signable_bytes()?;
        bytes.extend_from_slice(&self.signature);
        Ok(blake3_hash(&bytes))
    }

    /// Encodes the complete signed roster event into canonical binary bytes for storage or sync.
    pub fn to_bytes(&self) -> Result<Vec<u8>, ClefError> {
        let signable = self.canonical_signable_bytes()?;
        let mut enc = WireEncoder::with_capacity(signable.len() + 80);
        enc.write_bytes(&signable)?;
        enc.write_bytes(&self.signature)?;
        Ok(enc.finish())
    }

    /// Decodes a [`SignedRosterEvent`] from canonical binary bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ClefError> {
        let mut frame = cantus_tonic::codec::WireDecoder::new(bytes);
        let signable = frame.read_bytes()?;
        let signature: [u8; 64] = frame
            .read_bytes()?
            .try_into()
            .map_err(|_| ClefError::RosterChainInvalid)?;
        frame.finish()?;

        let mut dec = cantus_tonic::codec::WireDecoder::new(signable);
        if dec.read_bytes()? != ROSTER_EVENT_DOMAIN {
            return Err(ClefError::RosterChainInvalid);
        }
        let group_id = GroupId::from_bytes(dec.read_id16()?);
        let opus_id = OpusId::from_bytes(dec.read_id16()?);
        let octave_id = OctaveId::from_bytes(dec.read_id16()?);
        let seq = dec.read_u64()?;
        let prev_hash: [u8; 32] = dec
            .read_bytes()?
            .try_into()
            .map_err(|_| ClefError::RosterChainInvalid)?;
        let actor_user_id = UserId::from_bytes(dec.read_id16()?);
        let timestamp_ms = dec.read_u64()?;

        let kind = match dec.read_u8()? {
            KIND_GROUP_CREATED => {
                let initial_epoch = dec.read_u32()?;
                let grants = decode_grants(&mut dec)?;
                RosterEventKind::GroupCreated {
                    initial_epoch,
                    grants,
                }
            }
            KIND_MEMBER_ADDED => {
                let user_id = UserId::from_bytes(dec.read_id16()?);
                let epoch = dec.read_u32()?;
                let grant = decode_single_grant(&mut dec)?;
                RosterEventKind::MemberAdded {
                    user_id,
                    epoch,
                    grant,
                }
            }
            KIND_MEMBER_REVOKED_ROTATED => {
                let revoked_user_id = UserId::from_bytes(dec.read_id16()?);
                let new_epoch = dec.read_u32()?;
                let grants = decode_grants(&mut dec)?;
                RosterEventKind::MemberRevokedAndRotated {
                    revoked_user_id,
                    new_epoch,
                    grants,
                }
            }
            _ => return Err(ClefError::RosterChainInvalid),
        };
        dec.finish()?;

        Ok(Self {
            group_id,
            opus_id,
            octave_id,
            seq,
            prev_hash,
            actor_user_id,
            timestamp_ms,
            kind,
            signature,
        })
    }

    fn canonical_signable_bytes(&self) -> Result<Vec<u8>, ClefError> {
        let mut enc = WireEncoder::new();
        enc.write_bytes(ROSTER_EVENT_DOMAIN)?;
        enc.write_id16(self.group_id.as_bytes());
        enc.write_id16(self.opus_id.as_bytes());
        enc.write_id16(self.octave_id.as_bytes());
        enc.write_u64(self.seq);
        enc.write_bytes(&self.prev_hash)?;
        enc.write_id16(self.actor_user_id.as_bytes());
        enc.write_u64(self.timestamp_ms);

        match &self.kind {
            RosterEventKind::GroupCreated {
                initial_epoch,
                grants,
            } => {
                enc.write_u8(KIND_GROUP_CREATED);
                enc.write_u32(*initial_epoch);
                encode_grants(&mut enc, grants)?;
            }
            RosterEventKind::MemberAdded {
                user_id,
                epoch,
                grant,
            } => {
                enc.write_u8(KIND_MEMBER_ADDED);
                enc.write_id16(user_id.as_bytes());
                enc.write_u32(*epoch);
                encode_single_grant(&mut enc, grant)?;
            }
            RosterEventKind::MemberRevokedAndRotated {
                revoked_user_id,
                new_epoch,
                grants,
            } => {
                enc.write_u8(KIND_MEMBER_REVOKED_ROTATED);
                enc.write_id16(revoked_user_id.as_bytes());
                enc.write_u32(*new_epoch);
                encode_grants(&mut enc, grants)?;
            }
        }
        Ok(enc.finish())
    }
}

fn encode_grants(enc: &mut WireEncoder, grants: &[WrappedEpochGrant]) -> Result<(), ClefError> {
    let count = u32::try_from(grants.len()).map_err(|_| ClefError::RosterChainInvalid)?;
    enc.write_array_header(count);
    for grant in grants {
        encode_single_grant(enc, grant)?;
    }
    Ok(())
}

fn encode_single_grant(enc: &mut WireEncoder, grant: &WrappedEpochGrant) -> Result<(), ClefError> {
    enc.write_id16(grant.recipient_user_id.as_bytes());
    enc.write_id16(grant.epoch_key_id.as_bytes());
    enc.write_u32(grant.epoch);
    enc.write_bytes(&grant.fermata_envelope)?;
    Ok(())
}

fn decode_grants(
    dec: &mut cantus_tonic::codec::WireDecoder<'_>,
) -> Result<Vec<WrappedEpochGrant>, ClefError> {
    let count = dec.enter_array()? as usize;
    if count > 4096 {
        return Err(ClefError::RosterChainInvalid);
    }
    let mut grants = Vec::with_capacity(count);
    for _ in 0..count {
        grants.push(decode_single_grant(dec)?);
    }
    dec.exit_array();
    Ok(grants)
}

fn decode_single_grant(
    dec: &mut cantus_tonic::codec::WireDecoder<'_>,
) -> Result<WrappedEpochGrant, ClefError> {
    let recipient_user_id = UserId::from_bytes(dec.read_id16()?);
    let epoch_key_id = KeyId::from_bytes(dec.read_id16()?);
    let epoch = dec.read_u32()?;
    let fermata_envelope = dec.read_bytes()?.to_vec();
    Ok(WrappedEpochGrant {
        recipient_user_id,
        epoch_key_id,
        epoch,
        fermata_envelope,
    })
}

/// Authoritative group state derived strictly by replaying a verified Admin-signed roster chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedRosterState {
    /// Group identifier verified across every event in the chain.
    pub group_id: GroupId,
    /// Owning `Opus` identifier.
    pub opus_id: OpusId,
    /// Owning `Octave` identifier.
    pub octave_id: OctaveId,
    /// Current active cryptographic epoch derived from the signed chain.
    pub current_epoch: u32,
    /// Deterministic sorted active member set derived strictly from signed grants/revocations.
    pub members: Vec<UserId>,
    /// Sequence number of the head (latest) signed roster event.
    pub head_seq: u64,
    /// `BLAKE3` hash of the head signed roster event (for client chain-head pinning).
    pub head_hash: [u8; 32],
}

/// Verifies an entire sequence of [`SignedRosterEvent`]s for unbroken numbering, hash linkage,
/// and valid `Ed25519` Admin signatures.
pub fn verify_roster_chain(
    events: &[SignedRosterEvent],
    admin_vk: &VerifyingKey,
) -> Result<[u8; 32], ClefError> {
    let mut expected_prev = [0u8; 32];
    for (idx, event) in events.iter().enumerate() {
        let expected_seq = (idx as u64) + 1;
        if event.seq != expected_seq || event.prev_hash != expected_prev {
            return Err(ClefError::RosterChainInvalid);
        }
        let signable = event.canonical_signable_bytes()?;
        admin_vk
            .verify(&signable, &event.signature)
            .map_err(|_| ClefError::RosterChainInvalid)?;
        expected_prev = event.event_hash()?;
    }
    Ok(expected_prev)
}

/// Client- and server-side authoritative roster replay: verifies every `BLAKE3` link and Admin
/// `Ed25519` signature against `pinned_admin_vk`, rejects tail-truncation rollbacks below
/// `min_seq`, and derives `(current_epoch, members)` **solely** from the signed event payloads.
pub fn replay_and_verify_roster(
    events: &[SignedRosterEvent],
    pinned_admin_vk: &VerifyingKey,
    min_seq: u64,
) -> Result<VerifiedRosterState, ClefError> {
    replay_and_verify_roster_pinned(events, pinned_admin_vk, min_seq, None)
}

/// Authoritative roster replay enforcing an optional previously observed `(min_seq, head_hash)`
/// pin so clients detect both tail-truncation rollbacks AND forked alternate roster histories.
pub fn replay_and_verify_roster_pinned(
    events: &[SignedRosterEvent],
    pinned_admin_vk: &VerifyingKey,
    min_seq: u64,
    expected_min_seq_hash: Option<[u8; 32]>,
) -> Result<VerifiedRosterState, ClefError> {
    let Some(first) = events.first() else {
        return Err(ClefError::RosterChainInvalid);
    };
    let head_seq = events.len() as u64;
    if head_seq < min_seq {
        return Err(ClefError::RosterChainInvalid);
    }

    let head_hash = verify_roster_chain(events, pinned_admin_vk)?;
    if let Some(expected_hash) = expected_min_seq_hash {
        if min_seq == 0 {
            return Err(ClefError::RosterChainInvalid);
        }
        let anchor_idx = usize::try_from(min_seq - 1).map_err(|_| ClefError::RosterChainInvalid)?;
        let anchor = events
            .get(anchor_idx)
            .ok_or(ClefError::RosterChainInvalid)?;
        if anchor.event_hash()? != expected_hash {
            return Err(ClefError::RosterChainInvalid);
        }
    }
    let nil_user = UserId::from_bytes([0u8; 16]);
    let mut members: BTreeSet<UserId> = BTreeSet::new();
    let mut current_epoch = 0u32;

    for (idx, event) in events.iter().enumerate() {
        if event.group_id != first.group_id
            || event.opus_id != first.opus_id
            || event.octave_id != first.octave_id
        {
            return Err(ClefError::RosterChainInvalid);
        }
        match &event.kind {
            RosterEventKind::GroupCreated {
                initial_epoch,
                grants,
            } => {
                if idx != 0 || *initial_epoch == 0 {
                    return Err(ClefError::RosterChainInvalid);
                }
                current_epoch = *initial_epoch;
                for grant in grants {
                    if grant.epoch != current_epoch {
                        return Err(ClefError::RosterChainInvalid);
                    }
                    if grant.recipient_user_id != nil_user {
                        members.insert(grant.recipient_user_id);
                    }
                }
            }
            RosterEventKind::MemberAdded {
                user_id,
                epoch,
                grant,
            } => {
                if idx == 0
                    || *user_id == nil_user
                    || *epoch != current_epoch
                    || grant.epoch != current_epoch
                    || grant.recipient_user_id != *user_id
                {
                    return Err(ClefError::RosterChainInvalid);
                }
                members.insert(*user_id);
            }
            RosterEventKind::MemberRevokedAndRotated {
                revoked_user_id,
                new_epoch,
                grants,
            } => {
                if idx == 0 || *new_epoch <= current_epoch || !members.remove(revoked_user_id) {
                    return Err(ClefError::RosterChainInvalid);
                }
                for grant in grants {
                    if grant.epoch != *new_epoch || grant.recipient_user_id == *revoked_user_id {
                        return Err(ClefError::RosterChainInvalid);
                    }
                }
                current_epoch = *new_epoch;
            }
        }
    }

    Ok(VerifiedRosterState {
        group_id: first.group_id,
        opus_id: first.opus_id,
        octave_id: first.octave_id,
        current_epoch,
        members: members.into_iter().collect(),
        head_seq,
        head_hash,
    })
}

/// Seals an [`EpochKey`] into a hybrid post-quantum `Fermata` envelope for a member or Octave Escrow.
pub fn wrap_epoch_key_for_recipient(
    opus_id: OpusId,
    octave_id: OctaveId,
    group_id: GroupId,
    recipient_user_id: UserId,
    recipient_pk: &HybridPublicKey,
    epoch_key: &EpochKey,
) -> Result<WrappedEpochGrant, ClefError> {
    let ctx = EnvelopeContext {
        opus_id,
        octave_id,
        record_id: RecordId::from_bytes(*group_id.as_bytes()),
        version: u64::from(epoch_key.epoch()),
    };
    let mut enc = WireEncoder::with_capacity(64);
    enc.write_id16(epoch_key.key_id().as_bytes());
    enc.write_u32(epoch_key.epoch());
    enc.write_bytes(epoch_key.as_bytes())?;
    let mut payload = enc.finish();

    let envelope = VaultEnvelope::seal(
        &ctx,
        &payload,
        &[VaultRecipient::HybridPq(recipient_pk)],
        PaddingProfile::Bucket256,
    );
    cantus_tonic::secret::zeroize_slice(&mut payload);

    Ok(WrappedEpochGrant {
        recipient_user_id,
        epoch_key_id: epoch_key.key_id(),
        epoch: epoch_key.epoch(),
        fermata_envelope: envelope?,
    })
}

/// Unwraps a [`WrappedEpochGrant`] using the recipient's (or Octave Admin Escrow's) [`HybridKeyPair`].
pub fn unwrap_epoch_key_grant(
    opus_id: OpusId,
    octave_id: OctaveId,
    group_id: GroupId,
    grant: &WrappedEpochGrant,
    recipient_keypair: &HybridKeyPair,
) -> Result<EpochKey, ClefError> {
    let ctx = EnvelopeContext {
        opus_id,
        octave_id,
        record_id: RecordId::from_bytes(*group_id.as_bytes()),
        version: u64::from(grant.epoch),
    };
    let mut raw =
        VaultEnvelope::open_with_hybrid(&ctx, &grant.fermata_envelope, recipient_keypair)?;
    let mut dec = cantus_tonic::codec::WireDecoder::new(&raw);
    let key_id = KeyId::from_bytes(dec.read_id16()?);
    let epoch = dec.read_u32()?;
    let secret_bytes = dec.read_bytes()?.to_vec();
    dec.finish()?;
    cantus_tonic::secret::zeroize_slice(&mut raw);

    if key_id != grant.epoch_key_id || epoch != grant.epoch {
        return Err(ClefError::RosterChainInvalid);
    }

    Ok(EpochKey::from_bytes(
        key_id,
        epoch,
        SecretBytes::from_vec(secret_bytes),
    )?)
}
