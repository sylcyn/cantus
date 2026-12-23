//! Blind zero-knowledge relay engine (`BlindRelayHub`) implementing [`SyncTransport`].
//!
//! Stores strictly opaque `Fermata` ciphertexts (never receives keys or plaintext), assigns
//! monotonic per-`(OpusId, OctaveId)` sequence numbers, routes ephemeral presence frames strictly
//! in memory without persistence, and serves content-addressed encrypted attachment chunks.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::RwLock;

use cantus_fermata::blake3_hash;
use cantus_tonic::{DeviceId, OctaveId, OpusId, RecordId};

use crate::domain::blobs::EncryptedBlobChunk;
use crate::domain::ops::{EncryptedOpEnvelope, OpId};
use crate::domain::presence::EncryptedPresenceFrame;
use crate::error::CadenceError;
use crate::ports::transport::{SyncTransport, pull_budget_prefix_len};

/// Same limit per device as `cantus-echo`.
const MAX_PRESENCE_FRAMES_PER_DEVICE: usize = 64;
/// Devices per scope that can receive presence. Later ones still sync.
const MAX_PRESENCE_DEVICES: usize = 256;

type ScopeKey = (OpusId, OctaveId);

#[derive(Default)]
struct ScopeLog {
    next_seq: u64,
    op_index: BTreeMap<OpId, u64>,
    ops: Vec<EncryptedOpEnvelope>,
    subscribed_devices: BTreeSet<DeviceId>,
    ephemeral_presence: BTreeMap<DeviceId, Vec<EncryptedPresenceFrame>>,
    blobs: BTreeMap<[u8; 32], EncryptedBlobChunk>,
}

/// Blind, zero-knowledge in-memory relay hub: the backing store of a `lan-p2p` host and of
/// in-process simulations (`cantus-echo` has its own persistent relay store).
///
/// The hub cannot read ops, so `purge_record_ops` trusts the outer shred flag of the op it is
/// asked to keep: anyone who can push to the hub (on a LAN host, any allowed peer) can push an
/// envelope flagged as a shred for a visible `record_id` and purge that record's earlier ops.
/// Devices that had not pulled them yet never receive them. Closing this needs ops signed by
/// their author with write authorization checked before a purge.
#[derive(Default)]
pub struct BlindRelayHub {
    scopes: RwLock<BTreeMap<ScopeKey, ScopeLog>>,
}

impl BlindRelayHub {
    /// Creates an empty blind relay hub.
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a connected `device_id` to receive ephemeral live presence broadcasts for a scope.
    pub fn register_presence_peer(
        &self,
        opus_id: OpusId,
        octave_id: OctaveId,
        device_id: DeviceId,
    ) -> Result<(), CadenceError> {
        let mut scopes = self
            .scopes
            .write()
            .map_err(|_| CadenceError::Transport("relay lock poisoned".to_owned()))?;
        scopes
            .entry((opus_id, octave_id))
            .or_default()
            .subscribed_devices
            .insert(device_id);
        Ok(())
    }

    /// Returns all raw `Fermata` ciphertext bytes stored in the durable log for `(opus_id, octave_id)`
    /// (useful for zero-knowledge blind-server security assertions).
    pub fn raw_durable_payloads(
        &self,
        opus_id: OpusId,
        octave_id: OctaveId,
    ) -> Result<Vec<Vec<u8>>, CadenceError> {
        let scopes = self
            .scopes
            .read()
            .map_err(|_| CadenceError::Transport("relay lock poisoned".to_owned()))?;
        Ok(scopes.get(&(opus_id, octave_id)).map_or_default(|log| {
            log.ops
                .iter()
                .map(|op| op.fermata_envelope.clone())
                .collect()
        }))
    }

    /// Tamper helper strictly for verifying content-addressed integrity rejection in tests.
    pub fn replace_blob_chunk_for_test(
        &self,
        opus_id: OpusId,
        octave_id: OctaveId,
        chunk_hash: [u8; 32],
        replacement: EncryptedBlobChunk,
    ) -> Result<(), CadenceError> {
        let mut scopes = self
            .scopes
            .write()
            .map_err(|_| CadenceError::Transport("relay lock poisoned".to_owned()))?;
        scopes
            .entry((opus_id, octave_id))
            .or_default()
            .blobs
            .insert(chunk_hash, replacement);
        Ok(())
    }
}

impl SyncTransport for BlindRelayHub {
    fn push_ops(
        &self,
        opus_id: OpusId,
        octave_id: OctaveId,
        ops: &[EncryptedOpEnvelope],
    ) -> Result<Vec<(OpId, u64)>, CadenceError> {
        let mut scopes = self
            .scopes
            .write()
            .map_err(|_| CadenceError::Transport("relay lock poisoned".to_owned()))?;
        let log = scopes.entry((opus_id, octave_id)).or_default();

        let mut acks = Vec::with_capacity(ops.len());
        for op in ops {
            if op.opus_id != opus_id || op.octave_id != octave_id {
                return Err(CadenceError::InvalidOperation);
            }
            if let Some(&existing_seq) = log.op_index.get(&op.op_id) {
                acks.push((op.op_id, existing_seq));
                continue;
            }
            log.next_seq = log.next_seq.saturating_add(1);
            let seq = log.next_seq;
            let mut stored = op.clone();
            stored.server_seq = Some(seq);
            log.op_index.insert(op.op_id, seq);
            log.ops.push(stored);
            acks.push((op.op_id, seq));
        }
        Ok(acks)
    }

    fn pull_ops(
        &self,
        opus_id: OpusId,
        octave_id: OctaveId,
        since_seq: u64,
        limit: usize,
    ) -> Result<Vec<EncryptedOpEnvelope>, CadenceError> {
        let scopes = self
            .scopes
            .read()
            .map_err(|_| CadenceError::Transport("relay lock poisoned".to_owned()))?;
        let Some(log) = scopes.get(&(opus_id, octave_id)) else {
            return Ok(Vec::new());
        };
        let pending = || {
            log.ops
                .iter()
                .filter(|op| op.server_seq.is_some_and(|s| s > since_seq))
                .take(limit)
        };
        let within_budget = pull_budget_prefix_len(pending());
        Ok(pending().take(within_budget).cloned().collect())
    }

    fn broadcast_presence(&self, frame: &EncryptedPresenceFrame) -> Result<(), CadenceError> {
        let mut scopes = self
            .scopes
            .write()
            .map_err(|_| CadenceError::Transport("relay lock poisoned".to_owned()))?;
        let log = scopes.entry((frame.opus_id, frame.octave_id)).or_default();
        if log.subscribed_devices.len() < MAX_PRESENCE_DEVICES {
            log.subscribed_devices.insert(frame.sender_device_id);
        }
        let recipients: Vec<DeviceId> = log
            .subscribed_devices
            .iter()
            .copied()
            .filter(|&d| d != frame.sender_device_id)
            .collect();
        for peer in recipients {
            let queue = log.ephemeral_presence.entry(peer).or_default();
            // A device that left never polls, so keep only its latest frames.
            if queue.len() >= MAX_PRESENCE_FRAMES_PER_DEVICE {
                queue.remove(0);
            }
            queue.push(frame.clone());
        }
        Ok(())
    }

    fn poll_presence(
        &self,
        opus_id: OpusId,
        octave_id: OctaveId,
        receiver_device_id: DeviceId,
    ) -> Result<Vec<EncryptedPresenceFrame>, CadenceError> {
        let mut scopes = self
            .scopes
            .write()
            .map_err(|_| CadenceError::Transport("relay lock poisoned".to_owned()))?;
        let Some(log) = scopes.get_mut(&(opus_id, octave_id)) else {
            return Ok(Vec::new());
        };
        Ok(log
            .ephemeral_presence
            .remove(&receiver_device_id)
            .unwrap_or_default())
    }

    fn put_blob_chunk(&self, chunk: &EncryptedBlobChunk) -> Result<(), CadenceError> {
        if blake3_hash(&chunk.fermata_envelope) != chunk.chunk_hash {
            return Err(CadenceError::BlobIntegrityFailed);
        }
        let mut scopes = self
            .scopes
            .write()
            .map_err(|_| CadenceError::Transport("relay lock poisoned".to_owned()))?;
        // Content-addressed blob chunks are write-once so an existing hash cannot be overwritten.
        scopes
            .entry((chunk.opus_id, chunk.octave_id))
            .or_default()
            .blobs
            .entry(chunk.chunk_hash)
            .or_insert_with(|| chunk.clone());
        Ok(())
    }

    fn fetch_blob_chunk(
        &self,
        opus_id: OpusId,
        octave_id: OctaveId,
        chunk_hash: &[u8; 32],
    ) -> Result<Option<EncryptedBlobChunk>, CadenceError> {
        let scopes = self
            .scopes
            .read()
            .map_err(|_| CadenceError::Transport("relay lock poisoned".to_owned()))?;
        Ok(scopes
            .get(&(opus_id, octave_id))
            .and_then(|log| log.blobs.get(chunk_hash).cloned()))
    }

    fn purge_record_ops(
        &self,
        opus_id: OpusId,
        octave_id: OctaveId,
        record_id: RecordId,
        keep_op_id: OpId,
    ) -> Result<usize, CadenceError> {
        let mut scopes = self
            .scopes
            .write()
            .map_err(|_| CadenceError::Transport("relay lock poisoned".to_owned()))?;
        let Some(log) = scopes.get_mut(&(opus_id, octave_id)) else {
            return Err(CadenceError::NotFound);
        };
        let Some(anchor) = log
            .ops
            .iter()
            .find(|op| op.record_id == record_id && op.op_id == keep_op_id)
        else {
            return Err(CadenceError::NotFound);
        };
        if !anchor.is_shred {
            return Err(CadenceError::InvalidOperation);
        }
        let Some(keep_seq) = anchor.server_seq else {
            return Err(CadenceError::NotFound);
        };
        let mut removed_ids = Vec::new();
        log.ops.retain(|op| {
            let should_purge =
                op.record_id == record_id && op.server_seq.is_some_and(|s| s < keep_seq);
            if should_purge {
                removed_ids.push(op.op_id);
            }
            !should_purge
        });
        for id in &removed_ids {
            log.op_index.remove(id);
        }
        Ok(removed_ids.len())
    }
}
