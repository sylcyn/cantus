//! Storage-agnostic persistence port (`CadenceStore`) for durable ops, encrypted snapshots,
//! sync cursors, and content-addressed encrypted attachment chunks.

use cantus_tonic::hlc::HLC_ENCODED_LEN;
use cantus_tonic::{OctaveId, OpusId, RecordFilter, RecordId};

use crate::domain::blobs::EncryptedBlobChunk;
use crate::domain::ops::{EncryptedOpEnvelope, OpId};
use crate::error::CadenceError;

/// Stored local record row pairing minimal query-index columns with an encrypted `Fermata` snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredRecordRow {
    /// Target record identifier.
    pub record_id: RecordId,
    /// Owning `Opus` identifier.
    pub opus_id: OpusId,
    /// Owning `Octave` identifier.
    pub octave_id: OctaveId,
    /// Local collection name for client-side filtering.
    pub collection: String,
    /// Canonical 28-byte `Hlc` when currently soft-deleted (`None` when active), enabling
    /// global [`RecordFilter`] SQL queries.
    pub trashed_at_hlc: Option<[u8; HLC_ENCODED_LEN]>,
    /// Permanent crypto-shred flag (`true` once hard-deleted).
    pub shredded: bool,
    /// Canonical 28-byte highest `Hlc` observed for this record.
    pub updated_at_hlc: [u8; HLC_ENCODED_LEN],
    /// `Fermata`-encrypted canonical [`crate::domain::record::RecordState`] snapshot (empty when shredded).
    pub fermata_snapshot: Vec<u8>,
}

/// Persisted remote encrypted op envelope buffered in quarantine for later retry (e.g., after
/// receiving a newly rotated `EpochKey` or after local clock catch-up).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuarantinedOpEnvelope {
    /// Complete encrypted remote op envelope preserved verbatim for replay.
    pub envelope: EncryptedOpEnvelope,
    /// Diagnostic reason the op could not be applied on initial receipt.
    pub reason: String,
    /// Local timestamp (Unix milliseconds) when the op was first quarantined (a later replay of
    /// the same envelope never refreshes it).
    pub quarantined_at_ms: u64,
    /// `true` when the envelope could not be authenticated under any held key (e.g. unknown
    /// epoch key) or only under a retired key past its acceptance cutoff. Such entries are the
    /// cheapest thing a hostile relay or removed member can produce, so they may use at most
    /// [`MAX_UNAUTHENTICATED_QUARANTINE`] slots and the oldest one is evicted to make room; all
    /// other entries are never evicted.
    pub evictable: bool,
}

/// Maximum quarantined op envelopes persisted per `(OpusId, OctaveId)` by every store adapter.
pub const MAX_PERSISTED_QUARANTINE: usize = 1_024;

/// Maximum number of [`QuarantinedOpEnvelope::evictable`] entries per `(OpusId, OctaveId)`
/// (half of [`MAX_PERSISTED_QUARANTINE`]).
pub const MAX_UNAUTHENTICATED_QUARANTINE: usize = MAX_PERSISTED_QUARANTINE / 2;

/// Persisted blind-relay op purge queued after a local `ShredRecord` push so transient transport
/// failures never lose remote ciphertext purging.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PendingRecordPurge {
    /// Owning `Opus` identifier.
    pub opus_id: OpusId,
    /// Owning `Octave` identifier.
    pub octave_id: OctaveId,
    /// Permanently shredded record identifier.
    pub record_id: RecordId,
    /// `OpId` of the permanent `ShredRecord` tombstone retained on the relay.
    pub keep_op_id: OpId,
}

/// Domain-oriented persistence port implemented by `MemoryCadenceStore`, `SqliteCadenceStore`,
/// and future `PostgresCadenceStore`.
pub trait CadenceStore {
    /// Persists an encrypted op idempotently; returns `true` if inserted, `false` if already stored.
    fn save_op(&self, op: &EncryptedOpEnvelope) -> Result<bool, CadenceError>;
    /// Returns `true` if an op with `op_id` is already persisted locally.
    fn has_op(&self, record_id: RecordId, op_id: OpId) -> Result<bool, CadenceError> {
        Ok(self
            .list_record_ops(record_id)?
            .iter()
            .any(|op| op.op_id == op_id))
    }
    /// Lists local ops not yet acknowledged by a relay (`server_seq IS NULL`), ordered by `Hlc`.
    fn list_unsynced_ops(
        &self,
        opus_id: OpusId,
        octave_id: OctaveId,
    ) -> Result<Vec<EncryptedOpEnvelope>, CadenceError>;
    /// Records the relay-assigned sequence number for a previously local op.
    fn mark_op_synced(&self, op_id: OpId, server_seq: u64) -> Result<(), CadenceError>;
    /// Lists all durable ops recorded locally for `record_id`.
    fn list_record_ops(
        &self,
        record_id: RecordId,
    ) -> Result<Vec<EncryptedOpEnvelope>, CadenceError>;
    /// Purges prior encrypted ops for `record_id` upon permanent crypto-shredding (keeping only
    /// the shred tombstone op if newly saved afterward).
    fn purge_record_ops(&self, record_id: RecordId) -> Result<(), CadenceError>;
    /// Counts all persisted ops currently stored for `(opus_id, octave_id)` (useful for diagnostics).
    fn count_ops(&self, opus_id: OpusId, octave_id: OctaveId) -> Result<usize, CadenceError>;

    /// Inserts or replaces the encrypted materialized snapshot row for a record.
    fn save_record_snapshot(&self, row: &StoredRecordRow) -> Result<(), CadenceError>;
    /// Retrieves one stored record snapshot row by `record_id`.
    fn get_record_snapshot(
        &self,
        record_id: RecordId,
    ) -> Result<Option<StoredRecordRow>, CadenceError>;
    /// Lists non-shredded record rows matching `(opus_id, octave_id, optional collection, filter)`.
    fn list_record_snapshots(
        &self,
        opus_id: OpusId,
        octave_id: OctaveId,
        collection: Option<&str>,
        filter: RecordFilter,
    ) -> Result<Vec<StoredRecordRow>, CadenceError>;
    /// Lists every record snapshot row for `(opus_id, octave_id)` including trashed and shredded
    /// tombstones (used by [`crate::OctaveArchive`] export).
    fn list_all_record_snapshots(
        &self,
        opus_id: OpusId,
        octave_id: OctaveId,
    ) -> Result<Vec<StoredRecordRow>, CadenceError>;
    /// Lists all locally stored encrypted attachment chunks for `(opus_id, octave_id)`.
    fn list_all_blobs(
        &self,
        opus_id: OpusId,
        octave_id: OctaveId,
    ) -> Result<Vec<EncryptedBlobChunk>, CadenceError>;

    /// Reads the last pulled relay sequence watermark for `cursor_key` (`0` if never synced).
    fn get_sync_cursor(&self, cursor_key: &str) -> Result<u64, CadenceError>;
    /// Advances the stored relay sequence watermark for `cursor_key`.
    fn set_sync_cursor(
        &self,
        cursor_key: &str,
        opus_id: OpusId,
        octave_id: OctaveId,
        last_server_seq: u64,
    ) -> Result<(), CadenceError>;

    /// Persists a content-addressed encrypted attachment chunk idempotently.
    fn save_blob_chunk(&self, chunk: &EncryptedBlobChunk) -> Result<(), CadenceError>;
    /// Retrieves a content-addressed encrypted attachment chunk by its `BLAKE3` ciphertext hash.
    fn get_blob_chunk(
        &self,
        chunk_hash: &[u8; 32],
    ) -> Result<Option<EncryptedBlobChunk>, CadenceError>;

    /// Atomically applies record op purges (for shreds), inserts new encrypted ops, and upserts
    /// materialized record snapshots as one batched `SaveChanges` unit of work.
    ///
    /// Implementations MUST also delete every quarantined op envelope targeting a purged record
    /// (callers rely on this instead of issuing a separate, non-atomic
    /// [`Self::purge_quarantined_for_record`] after the commit).
    ///
    /// Concrete database adapters override this to run inside a single native transaction.
    fn commit_batch(
        &self,
        purges: &[RecordId],
        ops: &[EncryptedOpEnvelope],
        snapshots: &[StoredRecordRow],
    ) -> Result<(), CadenceError> {
        for rec_id in purges {
            self.purge_record_ops(*rec_id)?;
            let scope = ops
                .iter()
                .find(|op| op.record_id == *rec_id)
                .map(|op| (op.opus_id, op.octave_id))
                .or_else(|| {
                    snapshots
                        .iter()
                        .find(|row| row.record_id == *rec_id)
                        .map(|row| (row.opus_id, row.octave_id))
                });
            if let Some((opus_id, octave_id)) = scope {
                let _ = self.purge_quarantined_for_record(opus_id, octave_id, *rec_id)?;
            }
        }
        for op in ops {
            let _ = self.save_op(op)?;
        }
        for row in snapshots {
            self.save_record_snapshot(row)?;
        }
        Ok(())
    }

    /// Persists an unopenable or clock-skewed remote op envelope for bounded per-Octave retry.
    ///
    /// Returns `Ok(true)` if inserted/updated, or `Ok(false)` if this `(opus_id, octave_id)`
    /// quarantine is already at capacity (leaving existing potentially-decryptable ops intact).
    ///
    /// Implementations MUST keep the original `quarantined_at_ms` when the envelope is already
    /// quarantined, cap each scope at [`MAX_PERSISTED_QUARANTINE`] entries, and make room for a
    /// new entry by evicting the oldest [`QuarantinedOpEnvelope::evictable`] entry when either
    /// the scope is full or a new evictable entry would exceed
    /// [`MAX_UNAUTHENTICATED_QUARANTINE`]. Non-evictable entries are never evicted.
    fn save_quarantined_op(&self, item: &QuarantinedOpEnvelope) -> Result<bool, CadenceError>;

    /// Lists all persisted quarantined op envelopes for `(opus_id, octave_id)` ordered by `Hlc`.
    fn list_quarantined_ops(
        &self,
        opus_id: OpusId,
        octave_id: OctaveId,
    ) -> Result<Vec<QuarantinedOpEnvelope>, CadenceError>;

    /// Removes a quarantined op envelope after successful retry or explicit app discard.
    fn delete_quarantined_op(
        &self,
        opus_id: OpusId,
        octave_id: OctaveId,
        op_id: OpId,
    ) -> Result<bool, CadenceError>;

    /// Deletes every quarantined op envelope targeting `record_id` inside `(opus_id, octave_id)`
    /// (invoked upon permanent crypto-shredding so shredded ciphertexts never linger in quarantine).
    fn purge_quarantined_for_record(
        &self,
        opus_id: OpusId,
        octave_id: OctaveId,
        record_id: RecordId,
    ) -> Result<usize, CadenceError>;

    /// Queues a blind-relay `PurgeRecordOps` request for automatic retry on subsequent syncs.
    fn queue_pending_purge(&self, purge: &PendingRecordPurge) -> Result<(), CadenceError>;

    /// Lists all queued blind-relay record op purges for `(opus_id, octave_id)`.
    fn list_pending_purges(
        &self,
        opus_id: OpusId,
        octave_id: OctaveId,
    ) -> Result<Vec<PendingRecordPurge>, CadenceError>;

    /// Clears a queued blind-relay purge once acknowledged by the remote transport.
    fn clear_pending_purge(
        &self,
        opus_id: OpusId,
        octave_id: OctaveId,
        record_id: RecordId,
    ) -> Result<bool, CadenceError>;
}
