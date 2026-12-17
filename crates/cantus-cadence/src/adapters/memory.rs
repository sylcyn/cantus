//! Thread-safe in-memory [`CadenceStore`] adapter for deterministic offline sync tests.

use std::collections::BTreeMap;
use std::sync::RwLock;

use cantus_core::{OctaveId, OpusId, RecordFilter, RecordId};

use crate::domain::blobs::EncryptedBlobChunk;
use crate::domain::ops::{EncryptedOpEnvelope, OpId};
use crate::error::CadenceError;
use crate::ports::store::{CadenceStore, StoredRecordRow};

#[derive(Default)]
struct MemoryState {
    ops: BTreeMap<OpId, EncryptedOpEnvelope>,
    records: BTreeMap<RecordId, StoredRecordRow>,
    cursors: BTreeMap<String, u64>,
    blobs: BTreeMap<[u8; 32], EncryptedBlobChunk>,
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
    ) -> Result<(), CadenceError> {
        let mut s = self.write()?;
        for rec_id in purges {
            s.ops.retain(|_, op| op.record_id != *rec_id);
        }
        for op in ops {
            s.ops.entry(op.op_id).or_insert_with(|| op.clone());
        }
        for row in snapshots {
            s.records.insert(row.record_id, row.clone());
        }
        Ok(())
    }
}
