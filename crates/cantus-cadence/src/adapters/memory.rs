//! Thread-safe in-memory [`CadenceStore`] adapter for deterministic offline sync tests.

use std::collections::BTreeMap;
use std::sync::RwLock;

use cantus_tonic::{OctaveId, OpusId, RecordFilter, RecordId};

use crate::domain::blobs::EncryptedBlobChunk;
use crate::domain::ops::{EncryptedOpEnvelope, OpId};
use crate::error::CadenceError;
use crate::ports::store::{
    CadenceStore, MAX_PERSISTED_QUARANTINE, MAX_UNAUTHENTICATED_QUARANTINE, PendingRecordPurge,
    QuarantinedOpEnvelope, StoredRecordRow,
};

#[derive(Default)]
struct MemoryState {
    outbox: BTreeMap<u64, Intent>,
    ops: BTreeMap<OpId, EncryptedOpEnvelope>,
    records: BTreeMap<RecordId, StoredRecordRow>,
    cursors: BTreeMap<String, u64>,
    blobs: BTreeMap<[u8; 32], EncryptedBlobChunk>,
    quarantined: BTreeMap<(OpusId, OctaveId, OpId), QuarantinedOpEnvelope>,
    pending_purges: BTreeMap<(OpusId, OctaveId, RecordId), PendingRecordPurge>,
}

/// Zero-dependency in-memory implementation of [`CadenceStore`].
#[derive(Default)]
pub struct MemoryCadenceStore {
    state: RwLock<MemoryState>,
}

impl MemoryCadenceStore {
    /// Creates an empty in-memory store.
    pub fn new() -> Self {
        Self::default()
    }

    fn read(&self) -> Result<std::sync::RwLockReadGuard<'_, MemoryState>, CadenceError> {
        self.state
            .read()
            .map_err(|_| CadenceError::Storage("memory lock poisoned".to_owned()))
    }

    fn write(&self) -> Result<std::sync::RwLockWriteGuard<'_, MemoryState>, CadenceError> {
        self.state
            .write()
            .map_err(|_| CadenceError::Storage("memory lock poisoned".to_owned()))
    }
}

impl CadenceStore for MemoryCadenceStore {
    fn save_op(&self, op: &EncryptedOpEnvelope) -> Result<bool, CadenceError> {
        let mut s = self.write()?;
        if s.ops.contains_key(&op.op_id) {
            return Ok(false);
        }
        s.ops.insert(op.op_id, op.clone());
        Ok(true)
    }

    fn has_op(&self, _record_id: RecordId, op_id: OpId) -> Result<bool, CadenceError> {
        Ok(self.read()?.ops.contains_key(&op_id))
    }

    fn list_unsynced_ops(
        &self,
        opus_id: OpusId,
        octave_id: OctaveId,
    ) -> Result<Vec<EncryptedOpEnvelope>, CadenceError> {
        let s = self.read()?;
        let mut out: Vec<EncryptedOpEnvelope> = s
            .ops
            .values()
            .filter(|op| {
                op.opus_id == opus_id && op.octave_id == octave_id && op.server_seq.is_none()
            })
            .cloned()
            .collect();
        out.sort_by_key(|op| op.hlc);
        Ok(out)
    }

    fn mark_op_synced(&self, op_id: OpId, server_seq: u64) -> Result<(), CadenceError> {
        let mut s = self.write()?;
        if let Some(op) = s.ops.get_mut(&op_id) {
            op.server_seq = Some(server_seq);
        }
        Ok(())
    }

    fn list_record_ops(
        &self,
        record_id: RecordId,
    ) -> Result<Vec<EncryptedOpEnvelope>, CadenceError> {
        let s = self.read()?;
        let mut out: Vec<EncryptedOpEnvelope> = s
            .ops
            .values()
            .filter(|op| op.record_id == record_id)
            .cloned()
            .collect();
        out.sort_by_key(|op| op.hlc);
        Ok(out)
    }

    fn purge_record_ops(&self, record_id: RecordId) -> Result<(), CadenceError> {
        self.write()?.ops.retain(|_, op| op.record_id != record_id);
        Ok(())
    }

    fn count_ops(&self, opus_id: OpusId, octave_id: OctaveId) -> Result<usize, CadenceError> {
        let s = self.read()?;
        Ok(s.ops
            .values()
            .filter(|op| op.opus_id == opus_id && op.octave_id == octave_id)
            .count())
    }

    fn save_record_snapshot(&self, row: &StoredRecordRow) -> Result<(), CadenceError> {
        self.write()?.records.insert(row.record_id, row.clone());
        Ok(())
    }

    fn get_record_snapshot(
        &self,
        record_id: RecordId,
    ) -> Result<Option<StoredRecordRow>, CadenceError> {
        Ok(self.read()?.records.get(&record_id).cloned())
    }

    fn list_record_snapshots(
        &self,
        opus_id: OpusId,
        octave_id: OctaveId,
        collection: Option<&str>,
        filter: RecordFilter,
    ) -> Result<Vec<StoredRecordRow>, CadenceError> {
        let s = self.read()?;
        let out = s
            .records
            .values()
            .filter(|row| {
                row.opus_id == opus_id
                    && row.octave_id == octave_id
                    && !row.shredded
                    && collection.is_none_or(|c| row.collection == c)
                    && filter.matches(row.trashed_at_hlc.is_some())
            })
            .cloned()
            .collect();
        Ok(out)
    }

    fn list_all_record_snapshots(
        &self,
        opus_id: OpusId,
        octave_id: OctaveId,
    ) -> Result<Vec<StoredRecordRow>, CadenceError> {
        let s = self.read()?;
        Ok(s.records
            .values()
            .filter(|row| row.opus_id == opus_id && row.octave_id == octave_id)
            .cloned()
            .collect())
    }

    fn list_all_blobs(
        &self,
        opus_id: OpusId,
        octave_id: OctaveId,
    ) -> Result<Vec<EncryptedBlobChunk>, CadenceError> {
        let s = self.read()?;
        Ok(s.blobs
            .values()
            .filter(|b| b.opus_id == opus_id && b.octave_id == octave_id)
            .cloned()
            .collect())
    }

    fn get_sync_cursor(&self, cursor_key: &str) -> Result<u64, CadenceError> {
        Ok(self.read()?.cursors.get(cursor_key).copied().unwrap_or(0))
    }

    fn set_sync_cursor(
        &self,
        cursor_key: &str,
        _opus_id: OpusId,
        _octave_id: OctaveId,
        last_server_seq: u64,
    ) -> Result<(), CadenceError> {
        self.write()?
            .cursors
            .insert(cursor_key.to_owned(), last_server_seq);
        Ok(())
    }

    fn save_blob_chunk(&self, chunk: &EncryptedBlobChunk) -> Result<(), CadenceError> {
        self.write()?.blobs.insert(chunk.chunk_hash, chunk.clone());
        Ok(())
    }

    fn get_blob_chunk(
        &self,
        chunk_hash: &[u8; 32],
    ) -> Result<Option<EncryptedBlobChunk>, CadenceError> {
        Ok(self.read()?.blobs.get(chunk_hash).cloned())
    }

    fn commit_batch(
        &self,
        purges: &[RecordId],
        ops: &[EncryptedOpEnvelope],
        snapshots: &[StoredRecordRow],
        expected: &Revisions,
    ) -> Result<(), CadenceError> {
        let batch = Batch {
            purges,
            operations: ops,
            snapshots,
        };
        self.commit_with_intents(batch, expected, &[], 0)
    }

    fn save_quarantined_op(&self, item: &QuarantinedOpEnvelope) -> Result<bool, CadenceError> {
        let mut s = self.write()?;
        let key = (
            item.envelope.opus_id,
            item.envelope.octave_id,
            item.envelope.op_id,
        );
        if let Some(existing) = s.quarantined.get_mut(&key) {
            if existing.envelope.fermata_envelope == item.envelope.fermata_envelope {
                // A replay keeps the first-seen time so it cannot postpone expiry forever.
                existing.reason.clone_from(&item.reason);
                existing.evictable = item.evictable;
            } else if existing.evictable && !item.evictable {
                // Junk that copied this op's ID never keeps the genuine op out.
                existing.clone_from(item);
            }
            return Ok(true);
        }
        let in_scope = |(oid, oct, _): &(OpusId, OctaveId, OpId)| {
            *oid == item.envelope.opus_id && *oct == item.envelope.octave_id
        };
        let total = s.quarantined.keys().filter(|k| in_scope(k)).count();
        let evictable = s
            .quarantined
            .iter()
            .filter(|(k, q)| in_scope(k) && q.evictable)
            .count();
        if total >= MAX_PERSISTED_QUARANTINE
            || (item.evictable && evictable >= MAX_UNAUTHENTICATED_QUARANTINE)
        {
            // Only envelopes nobody could authenticate are ever evicted (oldest first).
            let oldest = s
                .quarantined
                .iter()
                .filter(|(k, q)| in_scope(k) && q.evictable)
                .min_by_key(|(_, q)| q.quarantined_at_ms)
                .map(|(k, _)| *k);
            let Some(oldest) = oldest else {
                return Ok(false);
            };
            s.quarantined.remove(&oldest);
        }
        s.quarantined.insert(key, item.clone());
        Ok(true)
    }

    fn list_quarantined_ops(
        &self,
        opus_id: OpusId,
        octave_id: OctaveId,
    ) -> Result<Vec<QuarantinedOpEnvelope>, CadenceError> {
        let s = self.read()?;
        let mut out: Vec<QuarantinedOpEnvelope> = s
            .quarantined
            .values()
            .filter(|q| q.envelope.opus_id == opus_id && q.envelope.octave_id == octave_id)
            .cloned()
            .collect();
        out.sort_by_key(|q| q.envelope.hlc);
        Ok(out)
    }

    fn delete_quarantined_op(
        &self,
        opus_id: OpusId,
        octave_id: OctaveId,
        op_id: OpId,
    ) -> Result<bool, CadenceError> {
        Ok(self
            .write()?
            .quarantined
            .remove(&(opus_id, octave_id, op_id))
            .is_some())
    }

    fn purge_quarantined_for_record(
        &self,
        opus_id: OpusId,
        octave_id: OctaveId,
        record_id: RecordId,
    ) -> Result<usize, CadenceError> {
        let mut s = self.write()?;
        let before = s.quarantined.len();
        s.quarantined.retain(|(oid, oct, _), item| {
            !(*oid == opus_id && *oct == octave_id && item.envelope.record_id == record_id)
        });
        Ok(before.saturating_sub(s.quarantined.len()))
    }

    fn queue_pending_purge(&self, purge: &PendingRecordPurge) -> Result<(), CadenceError> {
        self.write()?
            .pending_purges
            .insert((purge.opus_id, purge.octave_id, purge.record_id), *purge);
        Ok(())
    }

    fn list_pending_purges(
        &self,
        opus_id: OpusId,
        octave_id: OctaveId,
    ) -> Result<Vec<PendingRecordPurge>, CadenceError> {
        let s = self.read()?;
        Ok(s.pending_purges
            .values()
            .filter(|p| p.opus_id == opus_id && p.octave_id == octave_id)
            .copied()
            .collect())
    }

    fn clear_pending_purge(
        &self,
        opus_id: OpusId,
        octave_id: OctaveId,
        record_id: RecordId,
    ) -> Result<bool, CadenceError> {
        Ok(self
            .write()?
            .pending_purges
            .remove(&(opus_id, octave_id, record_id))
            .is_some())
    }
}

use crate::outbox::{AtomicOutboxStore, Batch, Intent, Revisions};
fn apply_batch(
    s: &mut MemoryState,
    Batch {
        purges,
        operations: ops,
        snapshots,
    }: Batch<'_>,
) {
    for rec_id in purges {
        s.ops.retain(|_, op| op.record_id != *rec_id);
        s.quarantined.retain(|_, q| q.envelope.record_id != *rec_id);
    }
    for op in ops {
        s.ops.entry(op.op_id).or_insert_with(|| op.clone());
    }
    for row in snapshots {
        s.records.insert(row.record_id, row.clone());
    }
}

impl AtomicOutboxStore for MemoryCadenceStore {
    fn prepare_outbox(&self) -> Result<(), CadenceError> {
        Ok(())
    }
    fn commit_with_intents(
        &self,
        batch: Batch<'_>,
        expected: &Revisions,
        intents: &[Intent],
        capacity: usize,
    ) -> Result<(), CadenceError> {
        let mut state = self.write()?;
        if expected
            .iter()
            .any(|(id, row)| state.records.get(id) != row.as_ref())
        {
            return Err(CadenceError::StaleRevision);
        }
        if !intents.is_empty() && state.outbox.len().saturating_add(intents.len()) > capacity {
            return Err(CadenceError::OutboxFull);
        }
        for (i, item) in intents.iter().enumerate() {
            if state
                .outbox
                .values()
                .chain(&intents[..i])
                .any(|other| other.id == item.id && other.destination == item.destination)
            {
                return Err(CadenceError::InvalidOperation);
            }
        }
        let last = state.outbox.last_key_value().map_or(0, |(&seq, _)| seq);
        last.checked_add(intents.len() as u64)
            .ok_or(CadenceError::InvalidOperation)?;
        apply_batch(&mut state, batch);
        for (index, intent) in intents.iter().enumerate() {
            state.outbox.insert(last + 1 + index as u64, intent.clone());
        }
        Ok(())
    }
    fn pending_summary(&self) -> Result<(usize, Option<u64>), CadenceError> {
        let state = self.read()?;
        Ok((
            state.outbox.len(),
            state.outbox.values().map(|i| i.created_ms).min(),
        ))
    }
    fn pending_end(&self, id: Option<[u8; 16]>) -> Result<u64, CadenceError> {
        Ok(self
            .read()?
            .outbox
            .iter()
            .rev()
            .find(|(_, item)| id.is_none_or(|v| item.id == v))
            .map_or(0, |(&seq, _)| seq))
    }
    fn pending_page(
        &self,
        after: u64,
        through: u64,
        limit: usize,
    ) -> Result<Vec<(u64, Intent)>, CadenceError> {
        if after >= through {
            return Ok(Vec::new());
        }
        Ok(self
            .read()?
            .outbox
            .range(after + 1..=through)
            .take(limit)
            .map(|(&seq, i)| (seq, i.clone()))
            .collect())
    }
    fn acknowledge(&self, id: [u8; 16], destination: u32) -> Result<(), CadenceError> {
        self.write()?
            .outbox
            .retain(|_, i| i.id != id || i.destination != destination);
        Ok(())
    }
}
