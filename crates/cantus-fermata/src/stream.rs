//! Continuous forward-secret, post-compromise-secure `Stream` mode (`EnvelopeMode::Stream = 0x02`).
//!
//! Built cleanly on `cantus-fermata::prim` with zero additional dependencies:
//! * **Hybrid PQ Group Key Schedule (`StreamSession` & `StreamCommit`):** Every group membership
//!   change (`Add`, `Remove`, `Update`) injects fresh CSPRNG entropy, mixes it with the transcript
//!   hash, wraps the new epoch secret to each authorized member via `X25519 + ML-KEM-768`, and
//!   signs the commit with `Ed25519`—providing quantum-resistant Post-Compromise Security (PCS).
//! * **Key Confirmation:** Every commit carries a `BLAKE3` MAC over its content keyed by a
//!   confirmation key derived from the new epoch secret, so a committer cannot hand different
//!   members different epoch secrets without those members rejecting the commit.
//! * **Per-Sender Symmetric Ratchet:** Each `(epoch, sender_leaf)` derives an independent one-way
//!   `BLAKE3` hash chain yielding single-use `XChaCha20-Poly1305` message keys that are zeroized
//!   immediately upon encryption or decryption (Forward Secrecy). Each message carries a fresh
//!   random 24-byte nonce, so a sender that rebuilds its session from the same commit and reuses
//!   a generation never repeats a key/nonce pair.
//! * **Out-of-Order & Replay Protection:** Bounded skipped-key cache (`DEFAULT_MAX_SKIP = 256`)
//!   tolerates reordered network packets while rejecting replays and generation-jump `DoS` attacks.

use std::collections::{BTreeMap, BTreeSet};

use cantus_tonic::codec::{WireDecoder, WireEncoder};
use cantus_tonic::secret::{ct_eq, zeroize_slice};
use cantus_tonic::{OctaveId, OpusId, SecretBytes};

use crate::error::FermataError;
use crate::keys::{HybridKeyPair, HybridPublicKey, SigningKeyPair, VerifyingKey};
use crate::padding::{PaddingProfile, pad, unpad};
use crate::prim::{self, AEAD_NONCE_LEN, ED25519_SIG_LEN, HASH_LEN, SYMMETRIC_KEY_LEN};
use crate::{CipherSuite, EnvelopeMode};

/// Default maximum out-of-order generation gap buffered per sender chain.
pub const DEFAULT_MAX_SKIP: u32 = 256;
/// Default maximum total skipped message keys buffered across all senders in an epoch.
pub const DEFAULT_MAX_TOTAL_SKIPPED: usize = 4_096;

const STREAM_MAGIC: &[u8; 4] = b"FMST";
/// `Stream` message frame format version carried in [`StreamEnvelopeHeader::version`].
///
/// Version `2` carries a random per-message AEAD nonce in the header; frames of any other
/// version are rejected with [`FermataError::UnsupportedVersion`].
pub const STREAM_MESSAGE_VERSION: u8 = 2;
const CTX_EPOCH_SECRET: &str = "cantus.fermata.stream.v1.epoch-secret";
const CTX_INIT_SECRET: &str = "cantus.fermata.stream.v1.init-secret";
const CTX_SENDER_CHAIN: &str = "cantus.fermata.stream.v1.sender-chain";
const CTX_MSG_KEY: &str = "cantus.fermata.stream.v1.msg-key";
const CTX_CHAIN_STEP: &str = "cantus.fermata.stream.v1.chain-step";
const CTX_GRANT_WRAP_KEY: &str = "cantus.fermata.stream.v1.grant-wrap-key";
const CTX_GRANT_WRAP_NONCE: &str = "cantus.fermata.stream.v1.grant-wrap-nonce";
const CTX_CONFIRMATION_KEY: &str = "cantus.fermata.stream.v2.confirmation-key";
const STREAM_COMMIT_DOMAIN: &[u8] = b"cantus.fermata.stream.v2.commit";
const STREAM_AAD_DOMAIN: &[u8] = b"cantus.fermata.stream.v1.aad";
const STREAM_MSG_SIG_DOMAIN: &[u8] = b"cantus.fermata.stream.v1.msg-sig";

/// Public roster entry describing one participant leaf in a [`StreamSession`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamMember {
    /// Stable monotonically assigned leaf index inside the group tree.
    pub leaf_index: u32,
    /// Member's hybrid post-quantum public key (`X25519 + ML-KEM-768`) for receiving epoch updates.
    pub encryption_key: HybridPublicKey,
    /// Member's `Ed25519` public key verifying signed [`StreamCommit`]s authored by this member.
    pub signing_key: VerifyingKey,
}

/// Reason for advancing a [`StreamSession`] to `epoch + 1`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StreamCommitKind {
    /// Adds a new participant leaf and rotates keys for PCS.
    AddMember(StreamMember),
    /// Removes `leaf_index` and rotates keys so the removed member cannot decrypt future epochs.
    RemoveMember {
        /// Leaf index permanently evicted from `epoch + 1` onward.
        leaf_index: u32,
    },
    /// Rotates the committing leaf's public key and injects fresh entropy for PCS recovery.
    UpdateSelf {
        /// Replacement hybrid PQ public key for the committing leaf.
        new_encryption_key: HybridPublicKey,
    },
}

/// Hybrid `X25519 + ML-KEM-768` wrapped epoch secret addressed to one active leaf.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WrappedStreamSecret {
    /// Target authorized leaf index.
    pub leaf_index: u32,
    /// Ephemeral `X25519` public key.
    pub ephemeral_x25519_pk: [u8; 32],
    /// FIPS 203 `ML-KEM-768` ciphertext (1088 bytes).
    pub mlkem_ciphertext: Vec<u8>,
    /// `XChaCha20-Poly1305` ciphertext sealing the 32-byte `new_epoch_secret`.
    pub wrapped_secret: Vec<u8>,
}

/// Signed epoch transition commit advancing every authorized member from `epoch - 1` to `epoch`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamCommit {
    /// Owning `Opus` identifier.
    pub opus_id: OpusId,
    /// Owning `Octave` identifier.
    pub octave_id: OctaveId,
    /// Unique 16-byte stream group identifier.
    pub group_id: [u8; 16],
    /// Newly created epoch number (`prev_epoch + 1`).
    pub new_epoch: u32,
    /// Leaf index of the member signing this commit.
    pub committer_leaf: u32,
    /// `BLAKE3` transcript hash of the preceding epoch (chains history tamper-evidently).
    pub prev_transcript_hash: [u8; HASH_LEN],
    /// Complete ordered active member roster for `new_epoch`.
    pub roster: Vec<StreamMember>,
    /// Per-member hybrid PQ wrapped epoch secrets (strictly excluding removed leaves).
    pub grants: Vec<WrappedStreamSecret>,
    /// Keyed `BLAKE3` MAC over the commit content (every field above), keyed by a confirmation
    /// key derived from the new epoch secret. Each member recomputes it from the secret it
    /// unwrapped and rejects the commit on mismatch, so all accepting members share one secret.
    pub confirmation_tag: [u8; HASH_LEN],
    /// `Ed25519` signature by `committer_leaf` over the canonical commit content followed by
    /// `confirmation_tag`.
    pub signature: [u8; ED25519_SIG_LEN],
}

impl StreamCommit {
    /// Encodes the commit content covered by `confirmation_tag` (everything except the tag and
    /// the signature).
    fn encode_content(&self) -> Result<WireEncoder, FermataError> {
        let mut enc = WireEncoder::new();
        enc.write_bytes(STREAM_COMMIT_DOMAIN)?;
        enc.write_id16(self.opus_id.as_bytes());
        enc.write_id16(self.octave_id.as_bytes());
        enc.write_id16(&self.group_id);
        enc.write_u32(self.new_epoch);
        enc.write_u32(self.committer_leaf);
        enc.write_bytes(&self.prev_transcript_hash)?;

        let roster_len =
            u32::try_from(self.roster.len()).map_err(|_| FermataError::InvalidEnvelope)?;
        enc.write_array_header(roster_len);
        for m in &self.roster {
            enc.write_u32(m.leaf_index);
            enc.write_bytes(m.encryption_key.x25519_bytes())?;
            enc.write_bytes(m.encryption_key.mlkem_bytes())?;
            enc.write_bytes(m.signing_key.as_bytes())?;
        }

        let grant_len =
            u32::try_from(self.grants.len()).map_err(|_| FermataError::InvalidEnvelope)?;
        enc.write_array_header(grant_len);
        for g in &self.grants {
            enc.write_u32(g.leaf_index);
            enc.write_bytes(&g.ephemeral_x25519_pk)?;
            enc.write_bytes(&g.mlkem_ciphertext)?;
            enc.write_bytes(&g.wrapped_secret)?;
        }
        Ok(enc)
    }

    fn canonical_content_bytes(&self) -> Result<Vec<u8>, FermataError> {
        Ok(self.encode_content()?.finish())
    }

    /// Bytes signed by the committer: the commit content followed by `confirmation_tag`.
    fn canonical_unsigned_bytes(&self) -> Result<Vec<u8>, FermataError> {
        let mut enc = self.encode_content()?;
        enc.write_bytes(&self.confirmation_tag)?;
        Ok(enc.finish())
    }

    /// Computes the deterministic `BLAKE3` transcript hash binding this signed commit.
    pub fn transcript_hash(&self) -> Result<[u8; HASH_LEN], FermataError> {
        let mut raw = self.canonical_unsigned_bytes()?;
        raw.extend_from_slice(&self.signature);
        Ok(prim::hash(&raw))
    }
}

/// Parsed unencrypted header of a `Stream` (`0x02`) wire envelope.
///
/// Wire frame: `bytes(header) || bytes(ciphertext) || bytes(ed25519_signature)`, where `header`
/// is `bytes("FMST") || u8 version || u8 mode || u16 cipher_suite || id16 group_id ||
/// u32 epoch || u32 sender_leaf || u32 generation || bytes(nonce[24])`. The whole header is part
/// of the AEAD associated data and of the sender's signature input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamEnvelopeHeader {
    /// `Stream` message frame format version ([`STREAM_MESSAGE_VERSION`]).
    pub version: u8,
    /// Envelope mode (`EnvelopeMode::Stream = 0x02`).
    pub mode: EnvelopeMode,
    /// Cipher suite (`0x0001`).
    pub cipher_suite: CipherSuite,
    /// Stream group identifier.
    pub group_id: [u8; 16],
    /// Epoch under which this message was ratcheted.
    pub epoch: u32,
    /// Leaf index of the sender.
    pub sender_leaf: u32,
    /// Monotonic generation counter within `(epoch, sender_leaf)`.
    pub generation: u32,
    /// Random `XChaCha20-Poly1305` nonce chosen by the sender for this message.
    pub nonce: [u8; AEAD_NONCE_LEN],
}

impl StreamEnvelopeHeader {
    fn encode(&self) -> Result<Vec<u8>, FermataError> {
        let mut enc = WireEncoder::with_capacity(64);
        enc.write_bytes(STREAM_MAGIC)?;
        enc.write_u8(self.version);
        enc.write_u8(self.mode as u8);
        enc.write_u16(self.cipher_suite as u16);
        enc.write_id16(&self.group_id);
        enc.write_u32(self.epoch);
        enc.write_u32(self.sender_leaf);
        enc.write_u32(self.generation);
        enc.write_bytes(&self.nonce)?;
        Ok(enc.finish())
    }

    fn decode(dec: &mut WireDecoder<'_>) -> Result<Self, FermataError> {
        if dec.read_bytes()? != STREAM_MAGIC {
            return Err(FermataError::InvalidEnvelope);
        }
        let version = dec.read_u8()?;
        if version != STREAM_MESSAGE_VERSION {
            return Err(FermataError::UnsupportedVersion(version));
        }
        let mode_byte = dec.read_u8()?;
        let mode =
            EnvelopeMode::from_u8(mode_byte).ok_or(FermataError::UnsupportedMode(mode_byte))?;
        if mode != EnvelopeMode::Stream {
            return Err(FermataError::UnsupportedMode(mode_byte));
        }
        let suite_code = dec.read_u16()?;
        let cipher_suite = CipherSuite::from_u16(suite_code)
            .ok_or(FermataError::UnsupportedCipherSuite(suite_code))?;
        let group_id = dec.read_id16()?;
        let epoch = dec.read_u32()?;
        let sender_leaf = dec.read_u32()?;
        let generation = dec.read_u32()?;
        let nonce: [u8; AEAD_NONCE_LEN] = dec
            .read_bytes()?
            .try_into()
            .map_err(|_| FermataError::InvalidEnvelope)?;
        Ok(Self {
            version,
            mode,
            cipher_suite,
            group_id,
            epoch,
            sender_leaf,
            generation,
            nonce,
        })
    }
}

/// Forward-secret per-sender symmetric hash chain with bounded out-of-order skipped key buffer.
struct SenderChainState {
    chain_key: SecretBytes,
    next_generation: u32,
    skipped: BTreeMap<u32, (u64, SecretBytes)>,
}

struct CandidateChainStep {
    msg_key: SecretBytes,
    remove_skipped: Option<u32>,
    advance: Option<ChainAdvance>,
}

struct ChainAdvance {
    new_chain_key: SecretBytes,
    new_next_generation: u32,
    newly_skipped: Vec<(u32, SecretBytes)>,
}

/// Returns `(next_chain_key, message_key)` for `generation`. The AEAD nonce is not derived here:
/// each sealed message carries its own random nonce.
fn step_chain_once(chain_key: &SecretBytes, generation: u32) -> (SecretBytes, SecretBytes) {
    let mut msg_mat = Vec::with_capacity(chain_key.len() + 4);
    msg_mat.extend_from_slice(chain_key.as_slice());
    msg_mat.extend_from_slice(&generation.to_be_bytes());

    let mut msg_key = prim::kdf_derive_key(CTX_MSG_KEY, &msg_mat);
    let mut next_chain = prim::kdf_derive_key(CTX_CHAIN_STEP, chain_key.as_slice());
    zeroize_slice(&mut msg_mat);

    let key_secret = SecretBytes::from_vec(msg_key.to_vec());
    zeroize_slice(&mut msg_key);

    let next_chain_secret = SecretBytes::from_vec(next_chain.to_vec());
    zeroize_slice(&mut next_chain);

    (next_chain_secret, key_secret)
}

impl SenderChainState {
    fn from_epoch_secret(epoch_secret: &SecretBytes, sender_leaf: u32) -> Self {
        let mut mat = Vec::with_capacity(epoch_secret.len() + 4);
        mat.extend_from_slice(epoch_secret.as_slice());
        mat.extend_from_slice(&sender_leaf.to_be_bytes());
        let mut initial = prim::kdf_derive_key(CTX_SENDER_CHAIN, &mat);
        zeroize_slice(&mut mat);
        let chain_key = SecretBytes::from_vec(initial.to_vec());
        zeroize_slice(&mut initial);
        Self {
            chain_key,
            next_generation: 0,
            skipped: BTreeMap::new(),
        }
    }

    fn derive_and_advance(&mut self) -> Result<(u32, SecretBytes), FermataError> {
        let generation = self.next_generation;
        let next_gen = generation
            .checked_add(1)
            .ok_or(FermataError::NonceExhausted)?;
        let (next_chain, key_secret) = step_chain_once(&self.chain_key, generation);
        // Immediately overwrite chain_key to preserve one-way forward secrecy.
        self.chain_key = next_chain;
        self.next_generation = next_gen;
        Ok((generation, key_secret))
    }

    /// Computes candidate key material for `target_gen` WITHOUT mutating chain state so forged
    /// headers failing AEAD authentication can never advance the ratchet or exhaust memory.
    fn prepare_key_for_generation(
        &self,
        target_gen: u32,
        max_skip: u32,
    ) -> Result<CandidateChainStep, FermataError> {
        if let Some((_, cached_key)) = self.skipped.get(&target_gen) {
            return Ok(CandidateChainStep {
                msg_key: SecretBytes::from_vec(cached_key.as_slice().to_vec()),
                remove_skipped: Some(target_gen),
                advance: None,
            });
        }
        if target_gen < self.next_generation {
            // Replayed or already-consumed generation -> fail closed.
            return Err(FermataError::DecryptionFailed);
        }
        let skip_count = target_gen.saturating_sub(self.next_generation);
        if skip_count > max_skip {
            return Err(FermataError::DecryptionFailed);
        }

        let mut sim_chain = SecretBytes::from_vec(self.chain_key.as_slice().to_vec());
        let mut sim_gen = self.next_generation;
        let mut newly_skipped = Vec::with_capacity(skip_count as usize);
        while sim_gen < target_gen {
            let next_gen = sim_gen.checked_add(1).ok_or(FermataError::NonceExhausted)?;
            let (next_chain, k) = step_chain_once(&sim_chain, sim_gen);
            newly_skipped.push((sim_gen, k));
            sim_chain = next_chain;
            sim_gen = next_gen;
        }
        let final_next_gen = sim_gen.checked_add(1).ok_or(FermataError::NonceExhausted)?;
        let (final_chain, msg_key) = step_chain_once(&sim_chain, sim_gen);
        Ok(CandidateChainStep {
            msg_key,
            remove_skipped: None,
            advance: Some(ChainAdvance {
                new_chain_key: final_chain,
                new_next_generation: final_next_gen,
                newly_skipped,
            }),
        })
    }

    /// Commits a previously prepared step strictly after sender signature & AEAD authentication
    /// succeed, evicting oldest skipped generations whenever the bounded buffer exceeds `max_skip`.
    fn commit_step(&mut self, step: CandidateChainStep, max_skip: u32, skip_seq: &mut u64) {
        if let Some(generation) = step.remove_skipped {
            let _ = self.skipped.remove(&generation);
        }
        if let Some(adv) = step.advance {
            for (g, k) in adv.newly_skipped {
                *skip_seq = skip_seq.saturating_add(1);
                self.skipped.insert(g, (*skip_seq, k));
            }
            while self.skipped.len() > max_skip as usize {
                let _ = self.skipped.pop_first();
            }
            self.chain_key = adv.new_chain_key;
            self.next_generation = adv.new_next_generation;
        }
    }
}

fn validate_roster_members(roster: &[StreamMember]) -> Result<BTreeSet<u32>, FermataError> {
    if roster.is_empty() {
        return Err(FermataError::NoRecipients);
    }
    let mut leaves = BTreeSet::new();
    let mut signing_keys = BTreeSet::new();
    for m in roster {
        // One leaf per index and one leaf per `Ed25519` identity: a signing key occupying two
        // leaves would make "which leaf is the admin / this sender" ambiguous.
        if !leaves.insert(m.leaf_index) || !signing_keys.insert(*m.signing_key.as_bytes()) {
            return Err(FermataError::InvalidEnvelope);
        }
    }
    Ok(leaves)
}

fn validate_commit_roster_and_grants(commit: &StreamCommit) -> Result<(), FermataError> {
    let roster_leaves = validate_roster_members(&commit.roster)?;
    let mut grant_leaves = BTreeSet::new();
    for grant in &commit.grants {
        if !grant_leaves.insert(grant.leaf_index) {
            return Err(FermataError::InvalidEnvelope);
        }
    }
    if grant_leaves != roster_leaves {
        return Err(FermataError::InvalidEnvelope);
    }
    Ok(())
}

/// Stateful client-side `Stream` (`0x02`) ratcheting group session.
///
/// * **Per-message forward secrecy:** `epoch_secret` is zeroized immediately after deriving
///   independent per-sender hash chains and an isolated `init_secret`; each message advances its
///   one-way chain and destroys used keys immediately.
/// * **Per-message sender authentication:** Every message is signed with the sender's `Ed25519`
///   key and verified against `roster[sender_leaf].signing_key` before touching any ratchet state.
/// * **Admin-anchored commits:** Membership changes (`AddMember`, `RemoveMember`) require the
///   pinned `admin_verifying_key`; non-admin members may only commit `UpdateSelf` key rotations.
pub struct StreamSession {
    opus_id: OpusId,
    octave_id: OctaveId,
    group_id: [u8; 16],
    epoch: u32,
    own_leaf: u32,
    own_signing_key: SigningKeyPair,
    admin_verifying_key: VerifyingKey,
    transcript_hash: [u8; HASH_LEN],
    init_secret: SecretBytes,
    roster: BTreeMap<u32, StreamMember>,
    chains: BTreeMap<u32, SenderChainState>,
    max_skip: u32,
    max_total_skipped: usize,
    skip_seq: u64,
}

impl StreamSession {
    /// Creates a brand-new `epoch = 1` [`StreamSession`] and initial signed [`StreamCommit`]
    /// for `initial_members` (pinning `creator_signing_key.verifying_key()` as group admin).
    pub fn create(
        opus_id: OpusId,
        octave_id: OctaveId,
        group_id: [u8; 16],
        creator_leaf: u32,
        creator_signing_key: &SigningKeyPair,
        initial_members: Vec<StreamMember>,
    ) -> Result<(Self, StreamCommit), FermataError> {
        let _ = validate_roster_members(&initial_members)?;
        let creator_present = initial_members.iter().any(|m| {
            m.leaf_index == creator_leaf && m.signing_key == creator_signing_key.verifying_key()
        });
        if !creator_present {
            return Err(FermataError::InvalidKeyMaterial);
        }

        let mut raw_secret = prim::random_array::<32>()?;
        let epoch_secret = SecretBytes::from_vec(raw_secret.to_vec());
        zeroize_slice(&mut raw_secret);

        let genesis_prev = [0u8; HASH_LEN];
        let commit = build_signed_commit(
            opus_id,
            octave_id,
            group_id,
            1,
            creator_leaf,
            creator_signing_key,
            genesis_prev,
            initial_members,
            &epoch_secret,
        )?;
        let transcript_hash = commit.transcript_hash()?;
        let own_signing_copy = SigningKeyPair::from_seed(SecretBytes::from_vec(
            creator_signing_key.seed_bytes().to_vec(),
        ))?;
        let session = Self::install_epoch(
            opus_id,
            octave_id,
            group_id,
            1,
            creator_leaf,
            own_signing_copy,
            creator_signing_key.verifying_key(),
            transcript_hash,
            epoch_secret,
            &commit.roster,
            DEFAULT_MAX_SKIP,
            DEFAULT_MAX_TOTAL_SKIPPED,
        );
        Ok((session, commit))
    }

    /// Joins an existing `Stream` group from a signed [`StreamCommit`] using `own_leaf`'s hybrid
    /// PQ private keypair, `own_signing_key`, and an out-of-band `pinned_admin_key` (preventing
    /// forged self-signed genesis/welcome commits).
    ///
    /// # Warning
    ///
    /// This accepts any `Opus`/`Octave`/group and **any epoch the admin ever signed**, including
    /// superseded welcomes: a relay that replays an old commit can make the joiner install a
    /// stale epoch (and members removed since then would still be in its roster). Callers that
    /// know which group and minimum epoch they are joining should use
    /// [`Self::join_from_commit_expecting`] instead.
    pub fn join_from_commit(
        commit: &StreamCommit,
        own_leaf: u32,
        own_encryption_keypair: &HybridKeyPair,
        own_signing_key: &SigningKeyPair,
        pinned_admin_key: &VerifyingKey,
    ) -> Result<Self, FermataError> {
        Self::join_from_commit_expecting(
            commit,
            own_leaf,
            own_encryption_keypair,
            own_signing_key,
            pinned_admin_key,
            None,
            0,
        )
    }

    /// Joins like [`Self::join_from_commit`], additionally rejecting the commit with
    /// [`FermataError::InvalidEnvelope`] when `expected_context` is `Some((opus_id, octave_id,
    /// group_id))` and differs from the commit's, or when the commit's epoch is below `min_epoch`
    /// (so an old welcome for another group or a superseded epoch from the same admin cannot be
    /// replayed to the joiner).
    pub fn join_from_commit_expecting(
        commit: &StreamCommit,
        own_leaf: u32,
        own_encryption_keypair: &HybridKeyPair,
        own_signing_key: &SigningKeyPair,
        pinned_admin_key: &VerifyingKey,
        expected_context: Option<(OpusId, OctaveId, [u8; 16])>,
        min_epoch: u32,
    ) -> Result<Self, FermataError> {
        if let Some((opus_id, octave_id, group_id)) = expected_context
            && (commit.opus_id != opus_id
                || commit.octave_id != octave_id
                || commit.group_id != group_id)
        {
            return Err(FermataError::InvalidEnvelope);
        }
        if commit.new_epoch < min_epoch {
            return Err(FermataError::InvalidEnvelope);
        }
        validate_commit_roster_and_grants(commit)?;
        // Verify commit signature directly against the out-of-band pinned admin key (never trust
        // the commit's own self-asserted roster as a trust root!).
        let unsigned = commit.canonical_unsigned_bytes()?;
        pinned_admin_key.verify(&unsigned, &commit.signature)?;
        let committer_matches = commit
            .roster
            .iter()
            .any(|m| m.leaf_index == commit.committer_leaf && m.signing_key == *pinned_admin_key);
        if !committer_matches {
            return Err(FermataError::SignatureInvalid);
        }
        let self_matches = commit
            .roster
            .iter()
            .any(|m| m.leaf_index == own_leaf && m.signing_key == own_signing_key.verifying_key());
        if !self_matches {
            return Err(FermataError::InvalidKeyMaterial);
        }

        let epoch_secret = unwrap_epoch_secret_for_leaf(commit, own_leaf, own_encryption_keypair)?;
        verify_confirmation_tag(commit, &epoch_secret)?;
        let transcript_hash = commit.transcript_hash()?;
        let own_signing_copy = SigningKeyPair::from_seed(SecretBytes::from_vec(
            own_signing_key.seed_bytes().to_vec(),
        ))?;
        Ok(Self::install_epoch(
            commit.opus_id,
            commit.octave_id,
            commit.group_id,
            commit.new_epoch,
            own_leaf,
            own_signing_copy,
            *pinned_admin_key,
            transcript_hash,
            epoch_secret,
            &commit.roster,
            DEFAULT_MAX_SKIP,
            DEFAULT_MAX_TOTAL_SKIPPED,
        ))
    }

    /// Configures the maximum out-of-order generation skip window per sender.
    #[must_use]
    pub const fn with_max_skip(mut self, max_skip: u32) -> Self {
        self.max_skip = max_skip;
        self
    }

    /// Configures the maximum total skipped message keys retained across all senders in an epoch.
    #[must_use]
    pub const fn with_max_total_skipped(mut self, max_total_skipped: usize) -> Self {
        self.max_total_skipped = max_total_skipped;
        self
    }

    /// Returns the total number of skipped message keys currently buffered across all senders.
    pub fn total_skipped_keys(&self) -> usize {
        self.chains.values().map(|c| c.skipped.len()).sum()
    }

    /// Returns the active group epoch number.
    pub const fn epoch(&self) -> u32 {
        self.epoch
    }

    /// Returns this participant's leaf index.
    pub const fn own_leaf(&self) -> u32 {
        self.own_leaf
    }

    /// Returns the 16-byte stream group identifier.
    pub const fn group_id(&self) -> &[u8; 16] {
        &self.group_id
    }

    /// Returns the current epoch's `BLAKE3` transcript hash.
    pub const fn transcript_hash(&self) -> &[u8; HASH_LEN] {
        &self.transcript_hash
    }

    /// Returns the pinned group admin `Ed25519` verifying key authorized for membership changes.
    pub const fn admin_verifying_key(&self) -> VerifyingKey {
        self.admin_verifying_key
    }

    /// Returns the number of active leaves in the current epoch.
    pub fn member_count(&self) -> usize {
        self.roster.len()
    }

    /// Authors a signed [`StreamCommit`] (`AddMember`, `RemoveMember`, or `UpdateSelf`),
    /// injects fresh post-compromise entropy, wraps the new epoch secret via `X25519 + ML-KEM-768`
    /// exclusively for authorized members, and transitions `self` to `epoch + 1`.
    ///
    /// Membership mutations (`AddMember` / `RemoveMember`) require the pinned admin key; non-admin
    /// members may only author [`StreamCommitKind::UpdateSelf`].
    pub fn commit(
        &mut self,
        kind: StreamCommitKind,
        own_signing_key: &SigningKeyPair,
    ) -> Result<StreamCommit, FermataError> {
        let Some(me) = self.roster.get(&self.own_leaf) else {
            return Err(FermataError::RecipientNotFound);
        };
        if me.signing_key != own_signing_key.verifying_key() {
            return Err(FermataError::SignatureInvalid);
        }
        let is_admin = own_signing_key.verifying_key() == self.admin_verifying_key;

        let mut next_roster = self.roster.clone();
        match kind {
            StreamCommitKind::AddMember(member) => {
                if !is_admin {
                    return Err(FermataError::SignatureInvalid);
                }
                if next_roster.contains_key(&member.leaf_index)
                    || next_roster
                        .values()
                        .any(|m| m.signing_key == member.signing_key)
                {
                    return Err(FermataError::InvalidKeyMaterial);
                }
                next_roster.insert(member.leaf_index, member);
            }
            StreamCommitKind::RemoveMember { leaf_index } => {
                if !is_admin {
                    return Err(FermataError::SignatureInvalid);
                }
                if leaf_index == self.own_leaf || next_roster.remove(&leaf_index).is_none() {
                    return Err(FermataError::RecipientNotFound);
                }
            }
            StreamCommitKind::UpdateSelf { new_encryption_key } => {
                if let Some(entry) = next_roster.get_mut(&self.own_leaf) {
                    entry.encryption_key = new_encryption_key;
                }
            }
        }

        let new_epoch = self
            .epoch
            .checked_add(1)
            .ok_or(FermataError::NonceExhausted)?;
        let mut fresh_entropy = prim::random_array::<32>()?;
        let new_epoch_secret = derive_next_epoch_secret(
            &self.init_secret,
            &self.transcript_hash,
            &fresh_entropy,
            new_epoch,
        );
        zeroize_slice(&mut fresh_entropy);

        let roster_vec: Vec<StreamMember> = next_roster.values().cloned().collect();
        let commit = build_signed_commit(
            self.opus_id,
            self.octave_id,
            self.group_id,
            new_epoch,
            self.own_leaf,
            own_signing_key,
            self.transcript_hash,
            roster_vec,
            &new_epoch_secret,
        )?;
        let next_transcript = commit.transcript_hash()?;
        let own_signing_copy = SigningKeyPair::from_seed(SecretBytes::from_vec(
            self.own_signing_key.seed_bytes().to_vec(),
        ))?;
        *self = Self::install_epoch(
            self.opus_id,
            self.octave_id,
            self.group_id,
            new_epoch,
            self.own_leaf,
            own_signing_copy,
            self.admin_verifying_key,
            next_transcript,
            new_epoch_secret,
            &commit.roster,
            self.max_skip,
            self.max_total_skipped,
        );
        Ok(commit)
    }

    /// Verifies and applies a peer's signed [`StreamCommit`], advancing to `epoch + 1`.
    ///
    /// Fails closed if the commit breaks hash chaining, has an invalid `Ed25519` signature,
    /// contains duplicate leaves, duplicate signing keys or missing/extra grants, moves or drops
    /// the pinned admin key from its current leaf, attempts unauthorized membership or key
    /// rewrites by a non-admin leaf, changes this member's own signing key, excludes `own_leaf`
    /// (revocation), or carries a `confirmation_tag` that does not match the unwrapped epoch
    /// secret. Nothing is changed unless every check passes.
    pub fn apply_commit(
        &mut self,
        commit: &StreamCommit,
        own_encryption_keypair: &HybridKeyPair,
    ) -> Result<(), FermataError> {
        if commit.opus_id != self.opus_id
            || commit.octave_id != self.octave_id
            || commit.group_id != self.group_id
            || commit.new_epoch != self.epoch.saturating_add(1)
            || commit.prev_transcript_hash != self.transcript_hash
        {
            return Err(FermataError::InvalidEnvelope);
        }
        validate_commit_roster_and_grants(commit)?;

        // Committer must be an existing member from the previous epoch.
        let prev_roster: Vec<StreamMember> = self.roster.values().cloned().collect();
        let committer_vk = verify_commit_signature(commit, &prev_roster)?;

        // Enforce strict commit authorization:
        // - Pinned admin may add/remove/update members, while keeping its own admin signing key at
        //   the same leaf it holds in the current roster (`committer_leaf`, whose current key was
        //   just verified to be the admin key). Finding the admin key at any other leaf is not
        //   enough: that would let a commit hand the admin's leaf to different key material.
        // - Non-admin members may ONLY rotate their own `encryption_key` (`UpdateSelf`).
        if committer_vk == self.admin_verifying_key {
            let admin_retained = commit.roster.iter().any(|m| {
                m.leaf_index == commit.committer_leaf && m.signing_key == self.admin_verifying_key
            });
            if !admin_retained {
                return Err(FermataError::SignatureInvalid);
            }
        } else {
            if commit.roster.len() != self.roster.len() {
                return Err(FermataError::SignatureInvalid);
            }
            for proposed in &commit.roster {
                let Some(existing) = self.roster.get(&proposed.leaf_index) else {
                    return Err(FermataError::SignatureInvalid);
                };
                if proposed.signing_key != existing.signing_key {
                    return Err(FermataError::SignatureInvalid);
                }
                if proposed.leaf_index != commit.committer_leaf
                    && proposed.encryption_key != existing.encryption_key
                {
                    return Err(FermataError::SignatureInvalid);
                }
            }
        }

        // Whoever commits, our own leaf must keep our signing key: a commit that swaps it would
        // leave this session signing with a key the rest of the group no longer accepts for us.
        let own_verifying_key = self.own_signing_key.verifying_key();
        match commit.roster.iter().find(|m| m.leaf_index == self.own_leaf) {
            Some(me) if me.signing_key == own_verifying_key => {}
            Some(_) => return Err(FermataError::SignatureInvalid),
            None => return Err(FermataError::RecipientNotFound),
        }

        let new_epoch_secret =
            unwrap_epoch_secret_for_leaf(commit, self.own_leaf, own_encryption_keypair)?;
        verify_confirmation_tag(commit, &new_epoch_secret)?;
        let next_transcript = commit.transcript_hash()?;
        let own_signing_copy = SigningKeyPair::from_seed(SecretBytes::from_vec(
            self.own_signing_key.seed_bytes().to_vec(),
        ))?;

        *self = Self::install_epoch(
            self.opus_id,
            self.octave_id,
            self.group_id,
            commit.new_epoch,
            self.own_leaf,
            own_signing_copy,
            self.admin_verifying_key,
            next_transcript,
            new_epoch_secret,
            &commit.roster,
            self.max_skip,
            self.max_total_skipped,
        );
        Ok(())
    }

    /// Encrypts and `Ed25519`-signs `plaintext` into a padded `Stream` (`0x02`) wire envelope
    /// using the next single-use ratcheted message key, immediately advancing and zeroizing the
    /// sender's chain state.
    pub fn seal_message(
        &mut self,
        plaintext: &[u8],
        padding: PaddingProfile,
    ) -> Result<Vec<u8>, FermataError> {
        let Some(chain) = self.chains.get_mut(&self.own_leaf) else {
            return Err(FermataError::RecipientNotFound);
        };
        let (generation, msg_key) = chain.derive_and_advance()?;
        // A fresh random nonce per message: the message key depends only on
        // `(epoch_secret, sender_leaf, generation)`, which repeats if this member rebuilds its
        // session from the same commit, so the nonce must not be derived from it.
        let msg_nonce = prim::random_array::<AEAD_NONCE_LEN>()?;

        let header = StreamEnvelopeHeader {
            version: STREAM_MESSAGE_VERSION,
            mode: EnvelopeMode::Stream,
            cipher_suite: CipherSuite::XChaCha20Poly1305X25519MlKem768Blake3,
            group_id: self.group_id,
            epoch: self.epoch,
            sender_leaf: self.own_leaf,
            generation,
            nonce: msg_nonce,
        };
        let header_bytes = header.encode()?;
        let aad = build_stream_aad(self.opus_id, self.octave_id, &header_bytes)?;
        let mut padded = pad(plaintext, padding)?;

        let mut key_arr: [u8; SYMMETRIC_KEY_LEN] = msg_key
            .as_slice()
            .try_into()
            .map_err(|_| FermataError::InvalidKeyMaterial)?;
        let ciphertext = prim::aead_seal(&key_arr, &msg_nonce, &aad, &padded);
        zeroize_slice(&mut key_arr);
        zeroize_slice(&mut padded);
        let ciphertext = ciphertext?;

        let sig_input = build_stream_sig_input(&aad, &ciphertext)?;
        let sender_sig = self.own_signing_key.sign(&sig_input)?;

        let mut out = WireEncoder::with_capacity(
            header_bytes.len() + ciphertext.len() + ED25519_SIG_LEN + 24,
        );
        out.write_bytes(&header_bytes)?;
        out.write_bytes(&ciphertext)?;
        out.write_bytes(&sender_sig)?;
        Ok(out.finish())
    }

    /// Authenticates (`Ed25519` sender signature + `XChaCha20-Poly1305` AEAD) and decrypts a
    /// `Stream` (`0x02`) wire envelope from any member in the current epoch, supporting bounded
    /// out-of-order delivery while rejecting impersonation, replays, or epoch mismatches.
    pub fn open_message(
        &mut self,
        envelope_bytes: &[u8],
    ) -> Result<(StreamEnvelopeHeader, Vec<u8>), FermataError> {
        let mut dec = WireDecoder::new(envelope_bytes);
        let header_bytes = dec.read_bytes()?;
        let ciphertext = dec.read_bytes()?;
        let sender_sig: [u8; ED25519_SIG_LEN] = dec
            .read_bytes()?
            .try_into()
            .map_err(|_| FermataError::InvalidEnvelope)?;
        dec.finish()?;

        let mut h_dec = WireDecoder::new(header_bytes);
        let header = StreamEnvelopeHeader::decode(&mut h_dec)?;
        h_dec.finish()?;

        if header.group_id != self.group_id || header.epoch != self.epoch {
            return Err(FermataError::DecryptionFailed);
        }
        let Some(sender) = self.roster.get(&header.sender_leaf) else {
            return Err(FermataError::RecipientNotFound);
        };
        let aad = build_stream_aad(self.opus_id, self.octave_id, header_bytes)?;
        let sig_input = build_stream_sig_input(&aad, ciphertext)?;
        sender.signing_key.verify(&sig_input, &sender_sig)?;

        let Some(chain) = self.chains.get_mut(&header.sender_leaf) else {
            return Err(FermataError::RecipientNotFound);
        };
        let candidate = chain.prepare_key_for_generation(header.generation, self.max_skip)?;

        let mut key_arr: [u8; SYMMETRIC_KEY_LEN] = candidate
            .msg_key
            .as_slice()
            .try_into()
            .map_err(|_| FermataError::InvalidKeyMaterial)?;
        let padded = prim::aead_open(&key_arr, &header.nonce, &aad, ciphertext);
        zeroize_slice(&mut key_arr);
        let plaintext = unpad(padded?)?;

        // Commit ratchet advancement strictly AFTER sender signature & AEAD authentication succeed.
        chain.commit_step(candidate, self.max_skip, &mut self.skip_seq);
        self.enforce_global_skipped_cap();
        Ok((header, plaintext))
    }

    fn enforce_global_skipped_cap(&mut self) {
        let total_skipped = self.total_skipped_keys();
        let Some(excess) = total_skipped
            .checked_sub(self.max_total_skipped)
            .filter(|&n| n > 0)
        else {
            return;
        };
        // Single pass: `skip_seq` values are unique across all chains, so the `excess` smallest
        // sequence numbers are exactly the globally oldest skipped keys.
        let mut by_age: Vec<(u64, u32, u32)> = self
            .chains
            .iter()
            .flat_map(|(&leaf, ch)| {
                ch.skipped
                    .iter()
                    .map(move |(&generation, (seq, _))| (*seq, leaf, generation))
            })
            .collect();
        by_age.sort_unstable();
        for (_, leaf, generation) in by_age.into_iter().take(excess) {
            if let Some(ch) = self.chains.get_mut(&leaf) {
                let _ = ch.skipped.remove(&generation);
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn install_epoch(
        opus_id: OpusId,
        octave_id: OctaveId,
        group_id: [u8; 16],
        epoch: u32,
        own_leaf: u32,
        own_signing_key: SigningKeyPair,
        admin_verifying_key: VerifyingKey,
        transcript_hash: [u8; HASH_LEN],
        epoch_secret: SecretBytes,
        members: &[StreamMember],
        max_skip: u32,
        max_total_skipped: usize,
    ) -> Self {
        let mut roster = BTreeMap::new();
        let mut chains = BTreeMap::new();
        for m in members {
            roster.insert(m.leaf_index, m.clone());
            chains.insert(
                m.leaf_index,
                SenderChainState::from_epoch_secret(&epoch_secret, m.leaf_index),
            );
        }
        // Derive an independent init_secret for the next epoch commit and drop epoch_secret now
        // so compromising RAM mid-epoch cannot re-derive past per-sender chain keys.
        let mut raw_init = prim::kdf_derive_key(CTX_INIT_SECRET, epoch_secret.as_slice());
        let init_secret = SecretBytes::from_vec(raw_init.to_vec());
        zeroize_slice(&mut raw_init);
        drop(epoch_secret);

        Self {
            opus_id,
            octave_id,
            group_id,
            epoch,
            own_leaf,
            own_signing_key,
            admin_verifying_key,
            transcript_hash,
            init_secret,
            roster,
            chains,
            max_skip,
            max_total_skipped,
            skip_seq: 0,
        }
    }
}

fn derive_next_epoch_secret(
    prev_secret: &SecretBytes,
    prev_transcript: &[u8; HASH_LEN],
    fresh_entropy: &[u8; 32],
    new_epoch: u32,
) -> SecretBytes {
    let mut mat = Vec::with_capacity(prev_secret.len() + HASH_LEN + 32 + 4);
    mat.extend_from_slice(prev_secret.as_slice());
    mat.extend_from_slice(prev_transcript);
    mat.extend_from_slice(fresh_entropy);
    mat.extend_from_slice(&new_epoch.to_be_bytes());
    let mut derived = prim::kdf_derive_key(CTX_EPOCH_SECRET, &mat);
    zeroize_slice(&mut mat);
    let out = SecretBytes::from_vec(derived.to_vec());
    zeroize_slice(&mut derived);
    out
}

fn build_stream_aad(
    opus_id: OpusId,
    octave_id: OctaveId,
    header_bytes: &[u8],
) -> Result<Vec<u8>, FermataError> {
    let mut enc = WireEncoder::with_capacity(64 + header_bytes.len());
    enc.write_bytes(STREAM_AAD_DOMAIN)?;
    enc.write_id16(opus_id.as_bytes());
    enc.write_id16(octave_id.as_bytes());
    enc.write_bytes(header_bytes)?;
    Ok(enc.finish())
}

fn build_stream_sig_input(aad: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, FermataError> {
    let ct_hash = prim::hash(ciphertext);
    let mut enc = WireEncoder::with_capacity(STREAM_MSG_SIG_DOMAIN.len() + aad.len() + 64);
    enc.write_bytes(STREAM_MSG_SIG_DOMAIN)?;
    enc.write_bytes(aad)?;
    enc.write_bytes(&ct_hash)?;
    Ok(enc.finish())
}

fn grant_aad(
    opus_id: OpusId,
    octave_id: OctaveId,
    group_id: &[u8; 16],
    epoch: u32,
    leaf_index: u32,
) -> [u8; 16 + 16 + 16 + 4 + 4] {
    let mut out = [0u8; 56];
    out[..16].copy_from_slice(opus_id.as_bytes());
    out[16..32].copy_from_slice(octave_id.as_bytes());
    out[32..48].copy_from_slice(group_id);
    out[48..52].copy_from_slice(&epoch.to_be_bytes());
    out[52..56].copy_from_slice(&leaf_index.to_be_bytes());
    out
}

#[allow(clippy::too_many_arguments)]
fn build_signed_commit(
    opus_id: OpusId,
    octave_id: OctaveId,
    group_id: [u8; 16],
    new_epoch: u32,
    committer_leaf: u32,
    committer_signing_key: &SigningKeyPair,
    prev_transcript_hash: [u8; HASH_LEN],
    mut roster: Vec<StreamMember>,
    new_epoch_secret: &SecretBytes,
) -> Result<StreamCommit, FermataError> {
    roster.sort_by_key(|m| m.leaf_index);
    let mut grants = Vec::with_capacity(roster.len());
    for member in &roster {
        let encap = prim::hybrid_kem_encap(
            member.encryption_key.x25519_bytes(),
            member.encryption_key.mlkem_bytes(),
        )?;
        let mut wrap_key = prim::kdf_derive_key(CTX_GRANT_WRAP_KEY, encap.shared_secret.as_slice());
        let mut nonce_full =
            prim::kdf_derive_key(CTX_GRANT_WRAP_NONCE, encap.shared_secret.as_slice());
        let mut wrap_nonce = [0u8; AEAD_NONCE_LEN];
        wrap_nonce.copy_from_slice(&nonce_full[..AEAD_NONCE_LEN]);
        zeroize_slice(&mut nonce_full);

        let aad = grant_aad(opus_id, octave_id, &group_id, new_epoch, member.leaf_index);
        let wrapped_secret =
            prim::aead_seal(&wrap_key, &wrap_nonce, &aad, new_epoch_secret.as_slice());
        zeroize_slice(&mut wrap_key);
        grants.push(WrappedStreamSecret {
            leaf_index: member.leaf_index,
            ephemeral_x25519_pk: encap.ephemeral_x25519_pk,
            mlkem_ciphertext: encap.mlkem_ciphertext,
            wrapped_secret: wrapped_secret?,
        });
    }

    let mut commit = StreamCommit {
        opus_id,
        octave_id,
        group_id,
        new_epoch,
        committer_leaf,
        prev_transcript_hash,
        roster,
        grants,
        confirmation_tag: [0u8; HASH_LEN],
        signature: [0u8; ED25519_SIG_LEN],
    };
    commit.confirmation_tag = compute_confirmation_tag(&commit, new_epoch_secret)?;
    let unsigned = commit.canonical_unsigned_bytes()?;
    commit.signature = committer_signing_key.sign(&unsigned)?;
    Ok(commit)
}

/// Computes the key confirmation MAC binding `commit`'s content to `epoch_secret`.
fn compute_confirmation_tag(
    commit: &StreamCommit,
    epoch_secret: &SecretBytes,
) -> Result<[u8; HASH_LEN], FermataError> {
    let content = commit.canonical_content_bytes()?;
    let confirmation_key = prim::WipeOnDrop(prim::kdf_derive_key(
        CTX_CONFIRMATION_KEY,
        epoch_secret.as_slice(),
    ));
    Ok(prim::keyed_hash(&confirmation_key.0, &content))
}

/// Checks in constant time that `commit.confirmation_tag` matches the epoch secret this member
/// unwrapped, rejecting a commit that gave members different secrets.
fn verify_confirmation_tag(
    commit: &StreamCommit,
    epoch_secret: &SecretBytes,
) -> Result<(), FermataError> {
    let expected = compute_confirmation_tag(commit, epoch_secret)?;
    if ct_eq(&expected, &commit.confirmation_tag) {
        Ok(())
    } else {
        Err(FermataError::DecryptionFailed)
    }
}

fn verify_commit_signature(
    commit: &StreamCommit,
    authorizing_roster: &[StreamMember],
) -> Result<VerifyingKey, FermataError> {
    let committer = authorizing_roster
        .iter()
        .find(|m| m.leaf_index == commit.committer_leaf)
        .ok_or(FermataError::SignatureInvalid)?;
    let unsigned = commit.canonical_unsigned_bytes()?;
    committer.signing_key.verify(&unsigned, &commit.signature)?;
    Ok(committer.signing_key)
}

fn unwrap_epoch_secret_for_leaf(
    commit: &StreamCommit,
    own_leaf: u32,
    own_encryption_keypair: &HybridKeyPair,
) -> Result<SecretBytes, FermataError> {
    let grant = commit
        .grants
        .iter()
        .find(|g| g.leaf_index == own_leaf)
        .ok_or(FermataError::RecipientNotFound)?;

    let shared = prim::hybrid_kem_decap(
        own_encryption_keypair.x25519_sk(),
        own_encryption_keypair.public_key().x25519_bytes(),
        own_encryption_keypair.mlkem_seed(),
        own_encryption_keypair.public_key().mlkem_bytes(),
        &grant.ephemeral_x25519_pk,
        &grant.mlkem_ciphertext,
    )?;
    let mut wrap_key = prim::kdf_derive_key(CTX_GRANT_WRAP_KEY, shared.as_slice());
    let mut nonce_full = prim::kdf_derive_key(CTX_GRANT_WRAP_NONCE, shared.as_slice());
    let mut wrap_nonce = [0u8; AEAD_NONCE_LEN];
    wrap_nonce.copy_from_slice(&nonce_full[..AEAD_NONCE_LEN]);
    zeroize_slice(&mut nonce_full);

    let aad = grant_aad(
        commit.opus_id,
        commit.octave_id,
        &commit.group_id,
        commit.new_epoch,
        own_leaf,
    );
    let mut raw = prim::aead_open(&wrap_key, &wrap_nonce, &aad, &grant.wrapped_secret);
    zeroize_slice(&mut wrap_key);
    let raw = raw.as_mut().map_err(|e| e.clone())?;
    let secret = SecretBytes::from_vec(raw.clone());
    zeroize_slice(raw);
    Ok(secret)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[allow(clippy::too_many_lines)]
    #[test]
    fn stream_0x02_ratchet_out_of_order_replay_and_pq_pcs_revocation() -> Result<(), FermataError> {
        let opus = OpusId::DEFAULT;
        let octave = OctaveId::DEFAULT;
        let group_id = [0x42u8; 16];

        let alice_enc = HybridKeyPair::generate()?;
        let alice_sig = SigningKeyPair::generate()?;
        let bob_enc = HybridKeyPair::generate()?;
        let bob_sig = SigningKeyPair::generate()?;
        let carol_enc = HybridKeyPair::generate()?;
        let carol_sig = SigningKeyPair::generate()?;

        let m_alice = StreamMember {
            leaf_index: 0,
            encryption_key: alice_enc.public_key().clone(),
            signing_key: alice_sig.verifying_key(),
        };
        let m_bob = StreamMember {
            leaf_index: 1,
            encryption_key: bob_enc.public_key().clone(),
            signing_key: bob_sig.verifying_key(),
        };
        let m_carol = StreamMember {
            leaf_index: 2,
            encryption_key: carol_enc.public_key().clone(),
            signing_key: carol_sig.verifying_key(),
        };

        // 1. Alice creates epoch 1 with Alice + Bob.
        let (mut alice_sess, genesis) =
            StreamSession::create(opus, octave, group_id, 0, &alice_sig, vec![m_alice, m_bob])?;
        let mut bob_sess = StreamSession::join_from_commit(
            &genesis,
            1,
            &bob_enc,
            &bob_sig,
            &alice_sig.verifying_key(),
        )?;
        assert_eq!(alice_sess.epoch(), 1);
        assert_eq!(bob_sess.epoch(), 1);

        // Joining with an expectation accepts the matching context and rejects a different
        // group, a different Opus, or a commit older than the required epoch.
        let join_expecting = |context, min_epoch| {
            StreamSession::join_from_commit_expecting(
                &genesis,
                1,
                &bob_enc,
                &bob_sig,
                &alice_sig.verifying_key(),
                context,
                min_epoch,
            )
            .map(|s| s.epoch())
        };
        assert_eq!(join_expecting(Some((opus, octave, group_id)), 1), Ok(1));
        assert_eq!(
            join_expecting(Some((opus, octave, [0x43u8; 16])), 1),
            Err(FermataError::InvalidEnvelope)
        );
        assert_eq!(
            join_expecting(Some((OpusId::from_bytes([7u8; 16]), octave, group_id)), 1),
            Err(FermataError::InvalidEnvelope)
        );
        assert_eq!(
            join_expecting(Some((opus, octave, group_id)), 2),
            Err(FermataError::InvalidEnvelope)
        );

        // Joining with a wrong pinned admin key MUST fail closed!
        assert_eq!(
            StreamSession::join_from_commit(
                &genesis,
                1,
                &bob_enc,
                &bob_sig,
                &carol_sig.verifying_key()
            )
            .err(),
            Some(FermataError::SignatureInvalid)
        );

        // 2. Out-of-order forward-secret delivery (gen 0, 1, 2 delivered as 2, 0, 1).
        let env0 = alice_sess.seal_message(b"msg-zero", PaddingProfile::Bucket256)?;
        let env1 = alice_sess.seal_message(b"msg-one", PaddingProfile::Bucket256)?;
        let env2 = alice_sess.seal_message(b"msg-two", PaddingProfile::Bucket256)?;

        let (h2, p2) = bob_sess.open_message(&env2)?;
        assert_eq!(h2.mode, EnvelopeMode::Stream);
        assert_eq!(h2.generation, 2);
        assert_eq!(p2, b"msg-two");

        let (h0, p0) = bob_sess.open_message(&env0)?;
        assert_eq!(h0.generation, 0);
        assert_eq!(p0, b"msg-zero");

        let (h1, p1) = bob_sess.open_message(&env1)?;
        assert_eq!(h1.generation, 1);
        assert_eq!(p1, b"msg-one");

        // Replaying an already-consumed message fails closed (key destroyed on use!).
        assert_eq!(
            bob_sess.open_message(&env1),
            Err(FermataError::DecryptionFailed)
        );

        // 3. Alice adds Carol -> epoch 2 (PCS via Hybrid X25519 + ML-KEM-768).
        //    Non-admin Bob CANNOT add Carol or remove Alice!
        assert_eq!(
            bob_sess.commit(StreamCommitKind::AddMember(m_carol.clone()), &bob_sig),
            Err(FermataError::SignatureInvalid)
        );
        let add_commit = alice_sess.commit(StreamCommitKind::AddMember(m_carol), &alice_sig)?;
        bob_sess.apply_commit(&add_commit, &bob_enc)?;
        let mut carol_sess = StreamSession::join_from_commit(
            &add_commit,
            2,
            &carol_enc,
            &carol_sig,
            &alice_sig.verifying_key(),
        )?;
        assert_eq!(carol_sess.epoch(), 2);

        let e2_msg = carol_sess.seal_message(b"hello from carol", PaddingProfile::Exact)?;
        assert_eq!(alice_sess.open_message(&e2_msg)?.1, b"hello from carol");
        assert_eq!(bob_sess.open_message(&e2_msg)?.1, b"hello from carol");

        // Non-admin Bob CAN rotate his own PQ key via UpdateSelf!
        let bob_enc_v2 = HybridKeyPair::generate()?;
        let self_update = bob_sess.commit(
            StreamCommitKind::UpdateSelf {
                new_encryption_key: bob_enc_v2.public_key().clone(),
            },
            &bob_sig,
        )?;
        alice_sess.apply_commit(&self_update, &alice_enc)?;
        carol_sess.apply_commit(&self_update, &carol_enc)?;
        assert_eq!(alice_sess.epoch(), 3);

        // 4. Alice revokes Bob -> epoch 4; Bob cannot apply commit or decrypt epoch 4 messages!
        let revoke_commit =
            alice_sess.commit(StreamCommitKind::RemoveMember { leaf_index: 1 }, &alice_sig)?;
        carol_sess.apply_commit(&revoke_commit, &carol_enc)?;
        assert_eq!(
            bob_sess.apply_commit(&revoke_commit, &bob_enc_v2),
            Err(FermataError::RecipientNotFound)
        );

        let e3_secret =
            alice_sess.seal_message(b"post-revocation secret", PaddingProfile::Bucket256)?;
        assert_eq!(
            carol_sess.open_message(&e3_secret)?.1,
            b"post-revocation secret"
        );
        assert_eq!(
            bob_sess.open_message(&e3_secret),
            Err(FermataError::DecryptionFailed)
        );

        Ok(())
    }

    #[test]
    fn stream_rejects_forged_future_generation_without_mutating_ratchet_and_caps_total_skipped()
    -> Result<(), FermataError> {
        let opus = OpusId::DEFAULT;
        let octave = OctaveId::DEFAULT;
        let group_id = [0x99u8; 16];

        let alice_enc = HybridKeyPair::generate()?;
        let alice_sig = SigningKeyPair::generate()?;
        let bob_enc = HybridKeyPair::generate()?;
        let bob_sig = SigningKeyPair::generate()?;

        let m_alice = StreamMember {
            leaf_index: 0,
            encryption_key: alice_enc.public_key().clone(),
            signing_key: alice_sig.verifying_key(),
        };
        let m_bob = StreamMember {
            leaf_index: 1,
            encryption_key: bob_enc.public_key().clone(),
            signing_key: bob_sig.verifying_key(),
        };

        let (mut alice, genesis) =
            StreamSession::create(opus, octave, group_id, 0, &alice_sig, vec![m_alice, m_bob])?;
        let mut bob = StreamSession::join_from_commit(
            &genesis,
            1,
            &bob_enc,
            &bob_sig,
            &alice_sig.verifying_key(),
        )?
        .with_max_skip(4);

        let genuine0 = alice.seal_message(b"legit-zero", PaddingProfile::Exact)?;

        // Craft a forged packet claiming sender_leaf = 0 signed by Bob's key (impersonation!)
        let forged_header = StreamEnvelopeHeader {
            version: STREAM_MESSAGE_VERSION,
            mode: EnvelopeMode::Stream,
            cipher_suite: CipherSuite::XChaCha20Poly1305X25519MlKem768Blake3,
            group_id,
            epoch: 1,
            sender_leaf: 0,
            generation: 3,
            nonce: [0x11u8; AEAD_NONCE_LEN],
        };
        let forged_header_bytes = forged_header.encode()?;
        let forged_ct = [0xAAu8; 40];
        let forged_aad = build_stream_aad(opus, octave, &forged_header_bytes)?;
        let forged_sig_in = build_stream_sig_input(&forged_aad, &forged_ct)?;
        let bob_forged_sig = bob_sig.sign(&forged_sig_in)?;
        let mut enc = WireEncoder::new();
        enc.write_bytes(&forged_header_bytes)?;
        enc.write_bytes(&forged_ct)?;
        enc.write_bytes(&bob_forged_sig)?;
        let forged = enc.finish();

        // Impersonated packet MUST fail SignatureInvalid BEFORE touching Bob's ratchet!
        assert_eq!(
            bob.open_message(&forged),
            Err(FermataError::SignatureInvalid)
        );

        // Genuine generation 0 still opens cleanly afterward.
        let (hdr0, pt0) = bob.open_message(&genuine0)?;
        assert_eq!(hdr0.generation, 0);
        assert_eq!(pt0, b"legit-zero");

        // Now test bounded skipped-key eviction (`max_skip = 4`):
        // Seal gen 1..=7. Opening gen 4 skips {1, 2, 3}. Opening gen 7 skips {5, 6}, which
        // succeeds by evicting oldest dropped key {1} so memory stays <= 4 while the epoch lives on!
        let g1 = alice.seal_message(b"m1", PaddingProfile::Exact)?;
        let _g2 = alice.seal_message(b"m2", PaddingProfile::Exact)?;
        let g3 = alice.seal_message(b"m3", PaddingProfile::Exact)?;
        let g4 = alice.seal_message(b"m4", PaddingProfile::Exact)?;
        let _g5 = alice.seal_message(b"m5", PaddingProfile::Exact)?;
        let _g6 = alice.seal_message(b"m6", PaddingProfile::Exact)?;
        let g7 = alice.seal_message(b"m7", PaddingProfile::Exact)?;

        assert_eq!(bob.open_message(&g4)?.1, b"m4");
        assert_eq!(bob.open_message(&g7)?.1, b"m7");
        // Evicted oldest generation `g1` fails closed, while newer buffered `g3` still opens!
        assert_eq!(bob.open_message(&g1), Err(FermataError::DecryptionFailed));
        assert_eq!(bob.open_message(&g3)?.1, b"m3");

        // Single jump > max_skip (e.g., jumping 5 at once: gen 8..=12 skipped -> open gen 13) fails!
        for _ in 0..5 {
            let _ = alice.seal_message(b"drop", PaddingProfile::Exact)?;
        }
        let g13 = alice.seal_message(b"too-far", PaddingProfile::Exact)?;
        assert_eq!(bob.open_message(&g13), Err(FermataError::DecryptionFailed));
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    #[test]
    fn stream_rejects_duplicate_leaves_missing_grants_and_enforces_global_skipped_cap()
    -> Result<(), FermataError> {
        let opus = OpusId::DEFAULT;
        let octave = OctaveId::DEFAULT;
        let group_id = [0x77u8; 16];

        let alice_enc = HybridKeyPair::generate()?;
        let alice_sig = SigningKeyPair::generate()?;
        let bob_enc = HybridKeyPair::generate()?;
        let bob_sig = SigningKeyPair::generate()?;
        let carol_enc = HybridKeyPair::generate()?;
        let carol_sig = SigningKeyPair::generate()?;

        let m_alice = StreamMember {
            leaf_index: 0,
            encryption_key: alice_enc.public_key().clone(),
            signing_key: alice_sig.verifying_key(),
        };
        let m_bob = StreamMember {
            leaf_index: 1,
            encryption_key: bob_enc.public_key().clone(),
            signing_key: bob_sig.verifying_key(),
        };
        let m_carol = StreamMember {
            leaf_index: 2,
            encryption_key: carol_enc.public_key().clone(),
            signing_key: carol_sig.verifying_key(),
        };

        // 1. Duplicate leaf in `create` fails closed!
        assert_eq!(
            StreamSession::create(
                opus,
                octave,
                group_id,
                0,
                &alice_sig,
                vec![m_alice.clone(), m_bob.clone(), m_bob.clone()],
            )
            .err(),
            Some(FermataError::InvalidEnvelope)
        );

        let (mut alice, genesis) = StreamSession::create(
            opus,
            octave,
            group_id,
            0,
            &alice_sig,
            vec![m_alice.clone(), m_bob.clone(), m_carol.clone()],
        )?;
        let mut bob = StreamSession::join_from_commit(
            &genesis,
            1,
            &bob_enc,
            &bob_sig,
            &alice_sig.verifying_key(),
        )?;
        let mut carol = StreamSession::join_from_commit(
            &genesis,
            2,
            &carol_enc,
            &carol_sig,
            &alice_sig.verifying_key(),
        )?
        .with_max_skip(4)
        .with_max_total_skipped(3);

        // 2. High #1 Regression: Non-admin Bob crafts a commit with duplicated leaf `[0, 1, 1]`
        //    to match `roster.len() == 3` and silently drop Carol (leaf 2)! MUST fail closed!
        let fake_secret = SecretBytes::from_vec(vec![0x42u8; 32]);
        let dup_commit = build_signed_commit(
            opus,
            octave,
            group_id,
            2,
            1,
            &bob_sig,
            *alice.transcript_hash(),
            vec![m_alice.clone(), m_bob.clone(), m_bob.clone()],
            &fake_secret,
        )?;
        assert_eq!(
            alice.apply_commit(&dup_commit, &alice_enc),
            Err(FermataError::InvalidEnvelope)
        );

        // 3. Commit missing a grant for Carol (even if signed by admin!) MUST fail closed!
        let mut missing_grant_commit = build_signed_commit(
            opus,
            octave,
            group_id,
            2,
            0,
            &alice_sig,
            *alice.transcript_hash(),
            vec![m_alice.clone(), m_bob.clone(), m_carol.clone()],
            &fake_secret,
        )?;
        let _ = missing_grant_commit.grants.pop();
        let unsigned = missing_grant_commit.canonical_unsigned_bytes()?;
        missing_grant_commit.signature = alice_sig.sign(&unsigned)?;
        assert_eq!(
            bob.apply_commit(&missing_grant_commit, &bob_enc),
            Err(FermataError::InvalidEnvelope)
        );
        assert_eq!(
            StreamSession::join_from_commit(
                &missing_grant_commit,
                1,
                &bob_enc,
                &bob_sig,
                &alice_sig.verifying_key(),
            )
            .err(),
            Some(FermataError::InvalidEnvelope)
        );

        // 4. Global skipped-key cap across multiple senders (`max_total_skipped = 3`):
        //    Alice skips 2 (gen 0,1) -> total 2. Bob skips 2 (gen 0,1) -> evicts Alice's oldest gen 0!
        let a0 = alice.seal_message(b"a0", PaddingProfile::Exact)?;
        let a1 = alice.seal_message(b"a1", PaddingProfile::Exact)?;
        let a2 = alice.seal_message(b"a2", PaddingProfile::Exact)?;
        let _b0 = bob.seal_message(b"b0", PaddingProfile::Exact)?;
        let b1 = bob.seal_message(b"b1", PaddingProfile::Exact)?;
        let b2 = bob.seal_message(b"b2", PaddingProfile::Exact)?;

        assert_eq!(carol.open_message(&a2)?.1, b"a2");
        assert_eq!(carol.total_skipped_keys(), 2);
        assert_eq!(carol.open_message(&b2)?.1, b"b2");
        assert_eq!(carol.total_skipped_keys(), 3);
        // Alice's oldest skipped key (a0) was evicted globally, while newer a1 & b1 still open!
        assert_eq!(carol.open_message(&a0), Err(FermataError::DecryptionFailed));
        assert_eq!(carol.open_message(&a1)?.1, b"a1");
        assert_eq!(carol.open_message(&b1)?.1, b"b1");
        assert_eq!(carol.total_skipped_keys(), 1);
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    #[test]
    fn stream_rejects_admin_key_moved_to_another_leaf_and_duplicate_signing_keys()
    -> Result<(), FermataError> {
        let opus = OpusId::DEFAULT;
        let octave = OctaveId::DEFAULT;
        let group_id = [0x55u8; 16];

        let alice_enc = HybridKeyPair::generate()?;
        let alice_sig = SigningKeyPair::generate()?;
        let bob_enc = HybridKeyPair::generate()?;
        let bob_sig = SigningKeyPair::generate()?;
        let carol_enc = HybridKeyPair::generate()?;
        let carol_sig = SigningKeyPair::generate()?;

        let m_alice = StreamMember {
            leaf_index: 0,
            encryption_key: alice_enc.public_key().clone(),
            signing_key: alice_sig.verifying_key(),
        };
        let m_bob = StreamMember {
            leaf_index: 1,
            encryption_key: bob_enc.public_key().clone(),
            signing_key: bob_sig.verifying_key(),
        };
        let m_carol = StreamMember {
            leaf_index: 2,
            encryption_key: carol_enc.public_key().clone(),
            signing_key: carol_sig.verifying_key(),
        };
        // Carol's encryption key under Bob's signing key at a third leaf.
        let bob_key_at_leaf_2 = StreamMember {
            leaf_index: 2,
            encryption_key: carol_enc.public_key().clone(),
            signing_key: bob_sig.verifying_key(),
        };

        // 1. A roster with one signing key at two leaves is rejected by `create`.
        assert_eq!(
            StreamSession::create(
                opus,
                octave,
                group_id,
                0,
                &alice_sig,
                vec![m_alice.clone(), m_bob.clone(), bob_key_at_leaf_2.clone()],
            )
            .err(),
            Some(FermataError::InvalidEnvelope)
        );

        let (mut alice, genesis) = StreamSession::create(
            opus,
            octave,
            group_id,
            0,
            &alice_sig,
            vec![m_alice.clone(), m_bob.clone()],
        )?;
        let mut bob = StreamSession::join_from_commit(
            &genesis,
            1,
            &bob_enc,
            &bob_sig,
            &alice_sig.verifying_key(),
        )?;
        let fake_secret = SecretBytes::from_vec(vec![0x42u8; 32]);

        // 2. Admin-signed commit that keeps the admin key in the roster but moves it from leaf 0
        //    to leaf 2, handing leaf 0 to Carol's keys. MUST fail closed!
        let moved_admin_commit = build_signed_commit(
            opus,
            octave,
            group_id,
            2,
            0,
            &alice_sig,
            *bob.transcript_hash(),
            vec![
                StreamMember {
                    leaf_index: 0,
                    ..m_carol.clone()
                },
                m_bob.clone(),
                StreamMember {
                    leaf_index: 2,
                    ..m_alice.clone()
                },
            ],
            &fake_secret,
        )?;
        assert_eq!(
            bob.apply_commit(&moved_admin_commit, &bob_enc),
            Err(FermataError::SignatureInvalid)
        );
        assert_eq!(bob.epoch(), 1);

        // 3. Admin-signed commit placing Bob's signing key at a second leaf is rejected by
        //    `apply_commit` and `join_from_commit`, and the admin cannot author one either.
        let dup_key_commit = build_signed_commit(
            opus,
            octave,
            group_id,
            2,
            0,
            &alice_sig,
            *bob.transcript_hash(),
            vec![m_alice.clone(), m_bob.clone(), bob_key_at_leaf_2.clone()],
            &fake_secret,
        )?;
        assert_eq!(
            bob.apply_commit(&dup_key_commit, &bob_enc),
            Err(FermataError::InvalidEnvelope)
        );
        assert_eq!(
            StreamSession::join_from_commit(
                &dup_key_commit,
                1,
                &bob_enc,
                &bob_sig,
                &alice_sig.verifying_key(),
            )
            .err(),
            Some(FermataError::InvalidEnvelope)
        );
        assert_eq!(
            alice
                .commit(StreamCommitKind::AddMember(bob_key_at_leaf_2), &alice_sig)
                .err(),
            Some(FermataError::InvalidKeyMaterial)
        );
        assert_eq!(alice.epoch(), 1);
        assert_eq!(bob.epoch(), 1);

        // 4. A legitimate admin commit (admin key stays at leaf 0) still applies.
        let add_carol = alice.commit(StreamCommitKind::AddMember(m_carol), &alice_sig)?;
        bob.apply_commit(&add_carol, &bob_enc)?;
        assert_eq!(bob.epoch(), 2);
        assert_eq!(bob.member_count(), 3);
        let msg = alice.seal_message(b"still-works", PaddingProfile::Exact)?;
        assert_eq!(bob.open_message(&msg)?.1, b"still-works");
        Ok(())
    }

    #[test]
    fn stream_global_skipped_cap_evicts_several_oldest_keys_in_one_pass() -> Result<(), FermataError>
    {
        let opus = OpusId::DEFAULT;
        let octave = OctaveId::DEFAULT;
        let group_id = [0x66u8; 16];

        let alice_enc = HybridKeyPair::generate()?;
        let alice_sig = SigningKeyPair::generate()?;
        let bob_enc = HybridKeyPair::generate()?;
        let bob_sig = SigningKeyPair::generate()?;
        let carol_enc = HybridKeyPair::generate()?;
        let carol_sig = SigningKeyPair::generate()?;
        let members = vec![
            StreamMember {
                leaf_index: 0,
                encryption_key: alice_enc.public_key().clone(),
                signing_key: alice_sig.verifying_key(),
            },
            StreamMember {
                leaf_index: 1,
                encryption_key: bob_enc.public_key().clone(),
                signing_key: bob_sig.verifying_key(),
            },
            StreamMember {
                leaf_index: 2,
                encryption_key: carol_enc.public_key().clone(),
                signing_key: carol_sig.verifying_key(),
            },
        ];
        let (mut alice, genesis) =
            StreamSession::create(opus, octave, group_id, 0, &alice_sig, members)?;
        let mut bob = StreamSession::join_from_commit(
            &genesis,
            1,
            &bob_enc,
            &bob_sig,
            &alice_sig.verifying_key(),
        )?;
        let mut carol = StreamSession::join_from_commit(
            &genesis,
            2,
            &carol_enc,
            &carol_sig,
            &alice_sig.verifying_key(),
        )?
        .with_max_total_skipped(4);

        // Alice skips generations 0..=2 (seq 1..=3), then Bob skips 0..=3 (seq 4..=7): total 7
        // against a cap of 4, so the three oldest keys (all of Alice's) go in a single pass.
        let a: Vec<Vec<u8>> = (0..4)
            .map(|_| alice.seal_message(b"a", PaddingProfile::Exact))
            .collect::<Result<_, _>>()?;
        let b: Vec<Vec<u8>> = (0..5)
            .map(|_| bob.seal_message(b"b", PaddingProfile::Exact))
            .collect::<Result<_, _>>()?;

        assert_eq!(carol.open_message(&a[3])?.1, b"a");
        assert_eq!(carol.total_skipped_keys(), 3);
        assert_eq!(carol.open_message(&b[4])?.1, b"b");
        assert_eq!(carol.total_skipped_keys(), 4);
        for evicted in &a[..3] {
            assert_eq!(
                carol.open_message(evicted),
                Err(FermataError::DecryptionFailed)
            );
        }
        for kept in &b[..4] {
            assert_eq!(carol.open_message(kept)?.1, b"b");
        }
        assert_eq!(carol.total_skipped_keys(), 0);
        Ok(())
    }

    struct Party {
        enc: HybridKeyPair,
        sig: SigningKeyPair,
        member: StreamMember,
    }

    fn party(leaf_index: u32) -> Result<Party, FermataError> {
        let enc = HybridKeyPair::generate()?;
        let sig = SigningKeyPair::generate()?;
        let member = StreamMember {
            leaf_index,
            encryption_key: enc.public_key().clone(),
            signing_key: sig.verifying_key(),
        };
        Ok(Party { enc, sig, member })
    }

    fn frame_ciphertext(frame: &[u8]) -> Result<Vec<u8>, FermataError> {
        let mut dec = WireDecoder::new(frame);
        let _header = dec.read_bytes()?;
        Ok(dec.read_bytes()?.to_vec())
    }

    #[test]
    fn stream_rejoined_sender_reusing_a_generation_uses_a_fresh_nonce() -> Result<(), FermataError>
    {
        let opus = OpusId::DEFAULT;
        let octave = OctaveId::DEFAULT;
        let group_id = [0x31u8; 16];
        let alice = party(0)?;
        let bob = party(1)?;
        let admin = alice.sig.verifying_key();

        let (mut alice_sess, genesis) = StreamSession::create(
            opus,
            octave,
            group_id,
            0,
            &alice.sig,
            vec![alice.member.clone(), bob.member.clone()],
        )?;
        let join_bob = || StreamSession::join_from_commit(&genesis, 1, &bob.enc, &bob.sig, &admin);

        // Bob sends generation 0, restarts, rejoins from the same welcome and sends generation 0
        // again with the same plaintext: the message key repeats, so the nonce must not.
        let first = join_bob()?.seal_message(b"same plaintext", PaddingProfile::Exact)?;
        let second = join_bob()?.seal_message(b"same plaintext", PaddingProfile::Exact)?;
        assert_ne!(frame_ciphertext(&first)?, frame_ciphertext(&second)?);

        // Each frame opens for a receiver that has not yet consumed generation 0.
        let (h_first, p_first) = alice_sess.open_message(&first)?;
        let mut alice_again =
            StreamSession::join_from_commit(&genesis, 0, &alice.enc, &alice.sig, &admin)?;
        let (h_second, p_second) = alice_again.open_message(&second)?;
        assert_eq!(h_first.generation, 0);
        assert_eq!(h_second.generation, 0);
        assert_ne!(h_first.nonce, h_second.nonce);
        assert_eq!(p_first, b"same plaintext");
        assert_eq!(p_second, b"same plaintext");
        // The same receiver still treats the second frame as a replay of generation 0.
        assert_eq!(
            alice_sess.open_message(&second),
            Err(FermataError::DecryptionFailed)
        );

        // A frame in the previous format version is rejected cleanly.
        let old_header = StreamEnvelopeHeader {
            version: 1,
            mode: EnvelopeMode::Stream,
            cipher_suite: CipherSuite::XChaCha20Poly1305X25519MlKem768Blake3,
            group_id,
            epoch: 1,
            sender_leaf: 1,
            generation: 1,
            nonce: [0u8; AEAD_NONCE_LEN],
        };
        let mut enc = WireEncoder::new();
        enc.write_bytes(&old_header.encode()?)?;
        enc.write_bytes(&[0u8; 32])?;
        enc.write_bytes(&[0u8; ED25519_SIG_LEN])?;
        assert_eq!(
            alice_sess.open_message(&enc.finish()),
            Err(FermataError::UnsupportedVersion(1))
        );
        Ok(())
    }

    /// Re-signs `commit` after replacing `victim_leaf`'s grant with the grant from `other`, so
    /// that leaf unwraps a different epoch secret from everyone else.
    fn split_commit(
        mut commit: StreamCommit,
        other: &StreamCommit,
        victim_leaf: u32,
        honest_secret: &SecretBytes,
        committer: &SigningKeyPair,
    ) -> Result<StreamCommit, FermataError> {
        let replacement = other
            .grants
            .iter()
            .find(|g| g.leaf_index == victim_leaf)
            .ok_or(FermataError::RecipientNotFound)?
            .clone();
        let slot = commit
            .grants
            .iter_mut()
            .find(|g| g.leaf_index == victim_leaf)
            .ok_or(FermataError::RecipientNotFound)?;
        *slot = replacement;
        commit.confirmation_tag = compute_confirmation_tag(&commit, honest_secret)?;
        commit.signature = committer.sign(&commit.canonical_unsigned_bytes()?)?;
        Ok(commit)
    }

    #[allow(clippy::too_many_lines)]
    #[test]
    fn stream_commit_wrapping_different_secrets_is_rejected_by_mismatched_member()
    -> Result<(), FermataError> {
        let opus = OpusId::DEFAULT;
        let octave = OctaveId::DEFAULT;
        let group_id = [0x32u8; 16];
        let alice = party(0)?;
        let bob = party(1)?;
        let carol = party(2)?;
        let admin = alice.sig.verifying_key();
        let roster = vec![
            alice.member.clone(),
            bob.member.clone(),
            carol.member.clone(),
        ];

        let (mut alice_sess, genesis) =
            StreamSession::create(opus, octave, group_id, 0, &alice.sig, roster.clone())?;
        let bob_sess = StreamSession::join_from_commit(&genesis, 1, &bob.enc, &bob.sig, &admin)?;
        let mut carol_sess =
            StreamSession::join_from_commit(&genesis, 2, &carol.enc, &carol.sig, &admin)?;
        let prev = *bob_sess.transcript_hash();

        let secret_honest = SecretBytes::from_vec(vec![0x51u8; 32]);
        let secret_split = SecretBytes::from_vec(vec![0x52u8; 32]);
        let build = |committer_leaf, signer: &SigningKeyPair, secret: &SecretBytes| {
            build_signed_commit(
                opus,
                octave,
                group_id,
                2,
                committer_leaf,
                signer,
                prev,
                roster.clone(),
                secret,
            )
        };

        // Non-admin Bob signs an `UpdateSelf`-shaped commit that wraps a different secret to
        // Carol. Alice's secret matches the confirmation tag; Carol's does not.
        let split_by_bob = split_commit(
            build(1, &bob.sig, &secret_honest)?,
            &build(1, &bob.sig, &secret_split)?,
            2,
            &secret_honest,
            &bob.sig,
        )?;
        assert_eq!(
            carol_sess.apply_commit(&split_by_bob, &carol.enc),
            Err(FermataError::DecryptionFailed)
        );
        assert_eq!(carol_sess.epoch(), 1);
        assert_eq!(carol_sess.transcript_hash(), &prev);
        alice_sess.apply_commit(&split_by_bob, &alice.enc)?;
        assert_eq!(alice_sess.epoch(), 2);

        // The same check guards joining: an admin-signed welcome that wraps a different secret
        // to Bob is rejected by Bob and accepted by Carol.
        let split_by_admin = split_commit(
            build(0, &alice.sig, &secret_honest)?,
            &build(0, &alice.sig, &secret_split)?,
            1,
            &secret_honest,
            &alice.sig,
        )?;
        assert_eq!(
            StreamSession::join_from_commit(&split_by_admin, 1, &bob.enc, &bob.sig, &admin).err(),
            Some(FermataError::DecryptionFailed)
        );
        let carol_joined =
            StreamSession::join_from_commit(&split_by_admin, 2, &carol.enc, &carol.sig, &admin)?;
        assert_eq!(carol_joined.epoch(), 2);

        // An honest commit is accepted by every member.
        let honest = build(1, &bob.sig, &secret_honest)?;
        carol_sess.apply_commit(&honest, &carol.enc)?;
        assert_eq!(carol_sess.epoch(), 2);
        Ok(())
    }

    #[test]
    fn stream_apply_commit_rejects_admin_commit_changing_own_signing_key()
    -> Result<(), FermataError> {
        let opus = OpusId::DEFAULT;
        let octave = OctaveId::DEFAULT;
        let group_id = [0x33u8; 16];
        let alice = party(0)?;
        let bob = party(1)?;
        let admin = alice.sig.verifying_key();

        let (_alice_sess, genesis) = StreamSession::create(
            opus,
            octave,
            group_id,
            0,
            &alice.sig,
            vec![alice.member.clone(), bob.member.clone()],
        )?;
        let mut bob_sess =
            StreamSession::join_from_commit(&genesis, 1, &bob.enc, &bob.sig, &admin)?;

        // Admin keeps Bob's encryption key (so Bob can unwrap) but swaps his signing key.
        let replacement_sig = SigningKeyPair::generate()?;
        let secret = SecretBytes::from_vec(vec![0x61u8; 32]);
        let swapped = build_signed_commit(
            opus,
            octave,
            group_id,
            2,
            0,
            &alice.sig,
            *bob_sess.transcript_hash(),
            vec![
                alice.member.clone(),
                StreamMember {
                    signing_key: replacement_sig.verifying_key(),
                    ..bob.member.clone()
                },
            ],
            &secret,
        )?;
        assert_eq!(
            bob_sess.apply_commit(&swapped, &bob.enc),
            Err(FermataError::SignatureInvalid)
        );
        assert_eq!(bob_sess.epoch(), 1);

        // The same commit with Bob's own signing key is accepted.
        let kept = build_signed_commit(
            opus,
            octave,
            group_id,
            2,
            0,
            &alice.sig,
            *bob_sess.transcript_hash(),
            vec![alice.member.clone(), bob.member.clone()],
            &secret,
        )?;
        bob_sess.apply_commit(&kept, &bob.enc)?;
        assert_eq!(bob_sess.epoch(), 2);
        Ok(())
    }
}
