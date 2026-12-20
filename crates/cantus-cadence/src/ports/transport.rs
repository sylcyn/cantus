//! Transport-agnostic dual-channel sync port (`SyncTransport`).
//!
//! Decouples `CadenceEngine`'s deterministic CRDT & presence protocol from the underlying wire
//! transport—allowing Phase 1 Blind Relays (`cantus-echo`), Phase 2 Local LAN P2P (blinded mDNS
//! + Noise), and air-gapped file exchange to share the exact same sync logic.

use cantus_tonic::{DeviceId, OctaveId, OpusId, RecordId};

use crate::domain::blobs::EncryptedBlobChunk;
use crate::domain::ops::{EncryptedOpEnvelope, OpId};
use crate::domain::presence::EncryptedPresenceFrame;
use crate::error::CadenceError;

/// Byte budget for the op envelopes returned by one `pull_ops` call (8 MiB, half the wire frame).
pub const MAX_PULL_RESPONSE_BYTES: usize = 8 * 1024 * 1024;

/// Fixed per-op framing overhead assumed when budgeting pull and push batches.
pub(crate) const OP_ENVELOPE_OVERHEAD_BYTES: usize = 128;

/// Returns how many leading `ops` fit in [`MAX_PULL_RESPONSE_BYTES`] (always at least one when
/// `ops` is non-empty, so a single oversized op can never stall a pull).
///
/// Relay and peer implementations of [`SyncTransport::pull_ops`] use this to return a short
/// batch instead of a response that exceeds the wire frame; callers keep pulling until a batch
/// comes back empty.
pub fn pull_budget_prefix_len<'a>(ops: impl IntoIterator<Item = &'a EncryptedOpEnvelope>) -> usize {
    let mut total = 0usize;
    let mut count = 0usize;
    for op in ops {
        total = total
            .saturating_add(op.fermata_envelope.len())
            .saturating_add(OP_ENVELOPE_OVERHEAD_BYTES);
        if count > 0 && total > MAX_PULL_RESPONSE_BYTES {
            break;
        }
        count += 1;
    }
    count
}

/// Pluggable blind transport supporting durable op deltas, ephemeral live presence, and lazy blobs.
pub trait SyncTransport {
    /// Pushes encrypted durable ops (`SyncChannel::DurableOps`) to the remote relay/peer and
    /// returns `(op_id, assigned_server_seq)` acknowledgments.
    fn push_ops(
        &self,
        opus_id: OpusId,
        octave_id: OctaveId,
        ops: &[EncryptedOpEnvelope],
    ) -> Result<Vec<(OpId, u64)>, CadenceError>;

    /// Pulls encrypted durable ops with `server_seq > since_seq` in ascending `server_seq` order
    /// (up to `limit` items).
    ///
    /// A batch may be shorter than `limit` (see [`pull_budget_prefix_len`]); only an empty batch
    /// means the log is exhausted.
    fn pull_ops(
        &self,
        opus_id: OpusId,
        octave_id: OctaveId,
        since_seq: u64,
        limit: usize,
    ) -> Result<Vec<EncryptedOpEnvelope>, CadenceError>;

    /// Broadcasts an ephemeral encrypted presence frame (`SyncChannel::EphemeralPresence`).
    ///
    /// Implementations MUST NOT persist presence frames to durable storage.
    fn broadcast_presence(&self, frame: &EncryptedPresenceFrame) -> Result<(), CadenceError>;

    /// Drains queued ephemeral encrypted presence frames addressed to `receiver_device_id`.
    fn poll_presence(
        &self,
        opus_id: OpusId,
        octave_id: OctaveId,
        receiver_device_id: DeviceId,
    ) -> Result<Vec<EncryptedPresenceFrame>, CadenceError>;

    /// Uploads a content-addressed encrypted attachment chunk to the blind blob store.
    fn put_blob_chunk(&self, chunk: &EncryptedBlobChunk) -> Result<(), CadenceError>;

    /// Lazily fetches a content-addressed encrypted attachment chunk by its `BLAKE3` hash.
    fn fetch_blob_chunk(
        &self,
        opus_id: OpusId,
        octave_id: OctaveId,
        chunk_hash: &[u8; 32],
    ) -> Result<Option<EncryptedBlobChunk>, CadenceError>;

    /// Purges all historical encrypted durable ops for `(opus_id, octave_id, record_id)` on a
    /// blind relay except `keep_op_id` (the permanent `ShredRecord` tombstone so offline peers
    /// still converge to the shredded state).
    ///
    /// Returns the number of historical op envelopes removed. Defaults to `Ok(0)` for transports
    /// without a durable relay log.
    fn purge_record_ops(
        &self,
        _opus_id: OpusId,
        _octave_id: OctaveId,
        _record_id: RecordId,
        _keep_op_id: OpId,
    ) -> Result<usize, CadenceError> {
        Ok(0)
    }
}
