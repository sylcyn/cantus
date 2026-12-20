//! `CadenceEngine`: offline-first field & collaborative text CRDT mutations, two-stage soft-delete
//! / crypto-shred lifecycle, blind delta sync, ephemeral presence, and lazy chunked attachments.

use std::collections::BTreeMap;

use cantus_fermata::{
    EnvelopeContext, EpochKey, FermataError, KeyId, PaddingProfile, VaultEnvelope, VaultRecipient,
};
use cantus_tonic::hlc::DEFAULT_MAX_DRIFT_MS;
use cantus_tonic::{DeviceId, Hlc, OctaveId, OpusId, RecordFilter, RecordId};

use crate::domain::blobs::{BlobManifest, open_blob_chunks, seal_blob_chunks};
use crate::domain::entity::{CantusEntity, EntityReader};
use crate::domain::ops::{EncryptedOpEnvelope, OpId, SyncOp, SyncOpKind};
use crate::domain::presence::{PresenceTracker, PresenceUpdate};
use crate::domain::record::{ConflictPolicy, FieldValue, RecordState};
use crate::domain::text_crdt::TextCrdt;
use crate::error::CadenceError;
use crate::ports::store::{
    CadenceStore, PendingRecordPurge, QuarantinedOpEnvelope, StoredRecordRow,
};
use crate::ports::transport::SyncTransport;
use crate::service::archive::{
    ArchiveExportOptions, ArchiveHeader, ArchiveKey, ImportMode, ImportSummary,
};
use crate::service::hooks::{ChangeEvent, ChangeHub, ChangeKind, ChangeListenerId, ChangeSource};
use crate::service::query::{LocalFieldIndex, RecordQuery, TypedCollection, TypedCollectionMut};
use crate::service::search::{LocalSearchIndex, SearchHit, SearchMode};
use crate::service::unit_of_work::{SaveSummary, UnitOfWork};

const SNAPSHOT_AAD_VERSION: u64 = 0x534e_4150; // "SNAP"
const DEFAULT_PULL_BATCH_LIMIT: usize = 512;
const MAX_PUSH_BATCH_OPS: usize = 512;
/// Maximum approximate encoded payload bytes per `push_ops` batch (8 MiB, well below the 16 MiB
/// wire frame limit so large offline backlogs or archive imports sync cleanly in chunks).
const MAX_PUSH_BATCH_BYTES: usize = 8 * 1024 * 1024;
const MAX_QUARANTINED_OPS: usize = 1_024;
/// Default TTL (7 days) after which still-unrecoverable persisted quarantine entries expire on
/// sync so a hostile relay cannot wedge an Octave permanently with unknown-key filler.
pub const DEFAULT_QUARANTINE_TTL_MS: u64 = 7 * 24 * 60 * 60 * 1_000;
/// Consecutive failed blind-relay purge attempts retried on every sync before backing off.
const PURGE_IMMEDIATE_ATTEMPTS: u32 = 8;

struct HistoricalEpochKey {
    key: EpochKey,
    /// When `Some(max_hlc_ms)`, remote ops sealed under this historical key are accepted ONLY if
    /// `op.hlc.physical_ms <= max_hlc_ms`. When `None`, the key is strictly local-only (decrypts
    /// pre-rotation local snapshots and archives, never authorizes new remote writes).
    remote_cutoff_ms: Option<u64>,
}
/// First backoff delay once [`PURGE_IMMEDIATE_ATTEMPTS`] is exhausted (doubles per failure).
const PURGE_BACKOFF_BASE_MS: u64 = 60_000;
/// Upper bound on the delay between two blind-relay purge attempts for one record.
const PURGE_BACKOFF_MAX_MS: u64 = 24 * 60 * 60 * 1_000;

/// In-memory retry bookkeeping for one queued blind-relay purge.
#[derive(Debug, Clone, Copy)]
struct PurgeBackoff {
    attempts: u32,
    last_attempt_ms: u64,
}

impl PurgeBackoff {
    /// Returns `true` when another relay purge attempt is due at `now_ms`.
    fn is_due(self, now_ms: u64) -> bool {
        if self.attempts < PURGE_IMMEDIATE_ATTEMPTS {
            return true;
        }
        let shift = (self.attempts - PURGE_IMMEDIATE_ATTEMPTS).min(16);
        let delay = (PURGE_BACKOFF_BASE_MS << shift).min(PURGE_BACKOFF_MAX_MS);
        // A rewound wall clock must never postpone a purge indefinitely.
        now_ms < self.last_attempt_ms || now_ms - self.last_attempt_ms >= delay
    }
}

/// Diagnostic record for a remote op that could not be decrypted, validated, or applied locally
/// and was quarantined so [`CadenceEngine::sync_with`] can continue advancing past it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuarantinedOp {
    /// Envelope operation identifier.
    pub op_id: OpId,
    /// Target record identifier from the outer envelope header.
    pub record_id: RecordId,
    /// Relay sequence number if delivered from a blind relay.
    pub server_seq: Option<u64>,
    /// Safe diagnostic reason (never contains plaintext secrets).
    pub reason: String,
}

/// Summary counts returned by [`CadenceEngine::sync_with`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SyncSummary {
    /// Number of local encrypted ops pushed to the blind relay/peer.
    pub pushed_ops: usize,
    /// Number of new remote encrypted ops pulled, decrypted, and merged locally.
    pub applied_remote_ops: usize,
    /// Number of wrong-epoch, clock-skewed, or otherwise not-yet-applicable remote ops durably
    /// quarantined for a later retry without stalling sync.
    pub quarantined_ops: usize,
    /// Number of remote ops (newly pulled or previously quarantined) permanently rejected because
    /// they either fail authenticated decryption under a held epoch key or carry a structurally
    /// malformed envelope/padding that can never succeed (inspect via
    /// [`CadenceEngine::last_rejected_ops`]).
    pub rejected_ops: usize,
    /// Number of persisted quarantined entries that failed with a non-quarantinable error during
    /// retry and were skipped rather than blocking remote pulls (inspect via
    /// [`CadenceEngine::last_quarantine_retry_errors`]).
    pub failed_quarantine_retries: usize,
    /// Number of queued blind-relay `ShredRecord` purge calls that failed or were deferred by
    /// retry backoff during this sync (inspect via [`CadenceEngine::last_purge_errors`]).
    pub pending_purge_failures: usize,
    /// Updated relay sequence watermark.
    pub new_cursor: u64,
}

/// Offline-first, encrypted CRDT synchronization engine bound to one `(OpusId, OctaveId, DeviceId)`.
pub struct CadenceEngine<S: CadenceStore> {
    store: S,
    opus_id: OpusId,
    octave_id: OctaveId,
    device_id: DeviceId,
    clock: Hlc,
    max_clock_drift_ms: u64,
    quarantine_ttl_ms: u64,
    historical_keys: BTreeMap<KeyId, HistoricalEpochKey>,
    presence: PresenceTracker,
    index: LocalFieldIndex,
    search_index: LocalSearchIndex,
    hooks: ChangeHub,
    quarantined_ops: Vec<QuarantinedOp>,
    quarantine_retry_errors: Vec<QuarantinedOp>,
    rejected_ops: Vec<QuarantinedOp>,
    rejected_op_count: usize,
    purge_attempts: BTreeMap<RecordId, PurgeBackoff>,
    last_purge_errors: Vec<(RecordId, String)>,
}

impl<S: CadenceStore> CadenceEngine<S> {
    /// Creates a new `CadenceEngine` over `store` initialized at `initial_time_ms`.
    pub fn new(
        store: S,
        opus_id: OpusId,
        octave_id: OctaveId,
        device_id: DeviceId,
        initial_time_ms: u64,
    ) -> Self {
        Self {
            store,
            opus_id,
            octave_id,
            device_id,
            clock: Hlc::new(initial_time_ms, device_id),
            max_clock_drift_ms: DEFAULT_MAX_DRIFT_MS,
            quarantine_ttl_ms: DEFAULT_QUARANTINE_TTL_MS,
            historical_keys: BTreeMap::new(),
            presence: PresenceTracker::default(),
            index: LocalFieldIndex::default(),
            search_index: LocalSearchIndex::default(),
            hooks: ChangeHub::default(),
            quarantined_ops: Vec::new(),
            quarantine_retry_errors: Vec::new(),
            rejected_ops: Vec::new(),
            rejected_op_count: 0,
            purge_attempts: BTreeMap::new(),
            last_purge_errors: Vec::new(),
        }
    }

    /// Configures the TTL (in milliseconds) after which still-unrecoverable persisted quarantine
    /// entries expire automatically on [`Self::sync_with`] / [`Self::retry_quarantined_ops`].
    /// Pass `0` to disable automatic expiry. Defaults to [`DEFAULT_QUARANTINE_TTL_MS`] (7 days).
    #[must_use]
    pub const fn with_quarantine_ttl_ms(mut self, ttl_ms: u64) -> Self {
        self.quarantine_ttl_ms = ttl_ms;
        self
    }

    /// Fluent helper registering a local-only historical (prior-epoch) [`EpochKey`] in this
    /// engine's keyring so pre-rotation local snapshots and archives continue to decrypt seamlessly
    /// after rotating to a newer active [`EpochKey`] without authorizing new remote writes under
    /// the retired key.
    #[must_use]
    pub fn with_historical_key(mut self, key: EpochKey) -> Self {
        self.add_historical_key(key);
        self
    }

    /// Registers a local-only historical (prior-epoch) [`EpochKey`] in this engine's keyring.
    ///
    /// Local snapshots and archives sealed under `key` continue to decrypt cleanly and are
    /// re-sealed under the new active `EpochKey` on update. Remote ops sealed under `key` are
    /// rejected so a removed member who retained an old key cannot forge new writes or shreds.
    /// Use [`Self::add_historical_key_with_cutoff`] to allow pre-rotation in-flight remote ops up
    /// to an explicit HLC timestamp cutoff.
    pub fn add_historical_key(&mut self, key: EpochKey) {
        self.historical_keys.insert(
            key.key_id(),
            HistoricalEpochKey {
                key,
                remote_cutoff_ms: None,
            },
        );
    }

    /// Fluent helper registering a historical [`EpochKey`] that decrypts local snapshots and
    /// accepts in-flight remote ops timestamped at or before `max_hlc_ms` (`op.hlc.physical_ms <=
    /// max_hlc_ms`), rejecting any remote op stamped after the cutoff.
    #[must_use]
    pub fn with_historical_key_with_cutoff(mut self, key: EpochKey, max_hlc_ms: u64) -> Self {
        self.add_historical_key_with_cutoff(key, max_hlc_ms);
        self
    }

    /// Registers a historical [`EpochKey`] that decrypts local snapshots and accepts in-flight
    /// remote ops strictly with `op.hlc.physical_ms <= max_hlc_ms`.
    pub fn add_historical_key_with_cutoff(&mut self, key: EpochKey, max_hlc_ms: u64) {
        self.historical_keys.insert(
            key.key_id(),
            HistoricalEpochKey {
                key,
                remote_cutoff_ms: Some(max_hlc_ms),
            },
        );
    }

    /// Returns the `KeyId`s of all registered historical epoch keys in this engine's keyring.
    pub fn historical_key_ids(&self) -> Vec<KeyId> {
        self.historical_keys.keys().copied().collect()
    }

    /// Re-encrypts every non-shredded local snapshot currently sealed under a historical key in
    /// the keyring so it is sealed directly under `new_epoch_key`.
    ///
    /// Returns the number of local snapshots re-encrypted.
    pub fn rekey_local_snapshots(
        &mut self,
        new_epoch_key: &EpochKey,
    ) -> Result<usize, CadenceError> {
        let rows = self
            .store
            .list_all_record_snapshots(self.opus_id, self.octave_id)?;
        let mut rekeyed = 0usize;
        for row in rows {
            if row.shredded || decode_snapshot_row(&row, new_epoch_key).is_ok() {
                continue;
            }
            let state = self.open_snapshot_row(&row, new_epoch_key)?;
            let updated = encode_snapshot_row(&state, new_epoch_key)?;
            self.store.save_record_snapshot(&updated)?;
            rekeyed += 1;
        }
        Ok(rekeyed)
    }

    /// Returns non-quarantinable errors recorded while skipping broken persisted quarantine
    /// entries during the most recent [`Self::retry_quarantined_ops`] / [`Self::sync_with`] run.
    pub fn last_quarantine_retry_errors(&self) -> &[QuarantinedOp] {
        &self.quarantine_retry_errors
    }

    /// Returns diagnostic `(record_id, error)` pairs for blind-relay purge failures encountered
    /// during the most recent [`Self::sync_with`].
    pub fn last_purge_errors(&self) -> &[(RecordId, String)] {
        &self.last_purge_errors
    }

    /// Returns the number of consecutive failed blind-relay purge attempts recorded for `record_id`.
    pub fn purge_attempt_count(&self, record_id: RecordId) -> u32 {
        self.purge_attempts
            .get(&record_id)
            .map_or(0, |backoff| backoff.attempts)
    }

    /// Resets per-record blind-relay purge retry counters so purges currently deferred by
    /// exponential backoff are retried immediately on the next [`Self::sync_with`].
    pub fn reset_purge_attempts(&mut self) {
        self.purge_attempts.clear();
        self.last_purge_errors.clear();
    }

    pub(crate) fn prune_in_memory_quarantine_for_records(&mut self, record_ids: &[RecordId]) {
        if record_ids.is_empty() {
            return;
        }
        self.quarantined_ops
            .retain(|q| !record_ids.contains(&q.record_id));
        self.quarantine_retry_errors
            .retain(|q| !record_ids.contains(&q.record_id));
    }

    pub(crate) fn open_snapshot_row(
        &self,
        row: &StoredRecordRow,
        active_key: &EpochKey,
    ) -> Result<RecordState, CadenceError> {
        match decode_snapshot_row(row, active_key) {
            Ok(state) => Ok(state),
            Err(CadenceError::Fermata(FermataError::RecipientNotFound)) => {
                // A failure under a key that DOES match the envelope slot (corruption) must not
                // be reported as a merely missing key.
                let mut held_key_failure = None;
                for entry in self.historical_keys.values() {
                    match decode_snapshot_row(row, &entry.key) {
                        Ok(state) => return Ok(state),
                        Err(CadenceError::Fermata(FermataError::RecipientNotFound)) => {}
                        Err(err) => {
                            let _ = held_key_failure.get_or_insert(err);
                        }
                    }
                }
                Err(held_key_failure
                    .unwrap_or(CadenceError::Fermata(FermataError::RecipientNotFound)))
            }
            Err(err) => Err(err),
        }
    }

    pub(crate) fn open_op_envelope(
        &self,
        env: &EncryptedOpEnvelope,
        active_key: &EpochKey,
    ) -> Result<SyncOp, CadenceError> {
        match env.open(active_key) {
            Ok(op) => Ok(op),
            Err(CadenceError::Fermata(FermataError::RecipientNotFound)) => {
                // `RecipientNotFound` means "epoch key not held" (retryable); any other failure
                // under a held key that matches the envelope slot is reported as-is so callers
                // can tell tampered ciphertext from a missing key. Historical keys reject remote
                // ops unless explicitly registered with a cutoff and `op.hlc.physical_ms <= cutoff`.
                let mut held_key_failure = None;
                for entry in self.historical_keys.values() {
                    match env.open(&entry.key) {
                        Ok(op) => match entry.remote_cutoff_ms {
                            Some(cutoff_ms) if op.hlc.physical_ms <= cutoff_ms => return Ok(op),
                            _ => return Err(CadenceError::InvalidOperation),
                        },
                        Err(CadenceError::Fermata(FermataError::RecipientNotFound)) => {}
                        Err(err) => {
                            let _ = held_key_failure.get_or_insert(err);
                        }
                    }
                }
                Err(held_key_failure
                    .unwrap_or(CadenceError::Fermata(FermataError::RecipientNotFound)))
            }
            Err(err) => Err(err),
        }
    }

    /// Returns any remote ops quarantined during recent sync runs (bounded to 1,024 newest entries).
    pub fn quarantined_ops(&self) -> &[QuarantinedOp] {
        &self.quarantined_ops
    }

    /// Drains and returns all in-memory quarantined remote op diagnostics accumulated so far.
    pub fn take_quarantined_ops(&mut self) -> Vec<QuarantinedOp> {
        core::mem::take(&mut self.quarantined_ops)
    }

    /// Returns diagnostics for remote ops permanently rejected during the most recent
    /// [`Self::retry_quarantined_ops`] / [`Self::sync_with`] run (bounded to 1,024 newest entries).
    ///
    /// A rejected op identified an epoch key this engine holds but failed authenticated
    /// decryption, so it can never be applied and is neither quarantined nor retried.
    pub fn last_rejected_ops(&self) -> &[QuarantinedOp] {
        &self.rejected_ops
    }

    /// Lists all persisted quarantined remote op envelopes stored durably in [`CadenceStore`]
    /// for later retry after key rotation or clock catch-up.
    pub fn persisted_quarantined_ops(&self) -> Result<Vec<QuarantinedOpEnvelope>, CadenceError> {
        self.store
            .list_quarantined_ops(self.opus_id, self.octave_id)
    }

    /// Retries every persisted quarantined op against `epoch_key` (plus registered historical keys)
    /// and `now_ms`.
    ///
    /// Ops that now decrypt, pass HLC drift validation, and merge cleanly are removed from
    /// quarantine. Ops that still fail with quarantinable errors remain persisted for a future
    /// retry. Entries addressed to a held epoch key that fail authenticated decryption are
    /// permanently rejected: removed from quarantine and recorded in
    /// [`Self::last_rejected_ops`]. Entries that hit non-quarantinable errors are recorded in
    /// [`Self::last_quarantine_retry_errors`] and skipped so a single broken entry never blocks
    /// other retries or remote pulls. Returns the number of newly applied ops.
    pub fn retry_quarantined_ops(
        &mut self,
        epoch_key: &EpochKey,
        now_ms: u64,
    ) -> Result<usize, CadenceError> {
        let items = self
            .store
            .list_quarantined_ops(self.opus_id, self.octave_id)?;
        self.quarantine_retry_errors.clear();
        self.rejected_ops.clear();
        self.rejected_op_count = 0;
        let mut recovered = 0usize;
        for item in items {
            match self.ingest_remote_op(&item.envelope, epoch_key, now_ms) {
                Ok(applied) => {
                    let _ = self.store.delete_quarantined_op(
                        self.opus_id,
                        self.octave_id,
                        item.envelope.op_id,
                    )?;
                    self.quarantined_ops
                        .retain(|q| q.op_id != item.envelope.op_id);
                    if applied {
                        recovered += 1;
                    }
                }
                Err(err) if is_rejected_remote_error(&err) => {
                    // Addressed to a held key yet unauthenticated: can never succeed, so free
                    // its quarantine slot instead of retrying forever.
                    let _ = self.store.delete_quarantined_op(
                        self.opus_id,
                        self.octave_id,
                        item.envelope.op_id,
                    )?;
                    self.quarantined_ops
                        .retain(|q| q.op_id != item.envelope.op_id);
                    self.record_rejected_op(&item.envelope, &err);
                }
                Err(err) if is_quarantinable_remote_error(&err) => {
                    // Still undecryptable or clock-skewed under current keyring / now_ms.
                    // Expire entries older than `quarantine_ttl_ms` so stale unknown-key filler
                    // cannot permanently wedge sync with `QuarantineFull`.
                    if self.quarantine_ttl_ms > 0
                        && now_ms.saturating_sub(item.quarantined_at_ms) >= self.quarantine_ttl_ms
                    {
                        let _ = self.store.delete_quarantined_op(
                            self.opus_id,
                            self.octave_id,
                            item.envelope.op_id,
                        )?;
                        self.quarantined_ops
                            .retain(|q| q.op_id != item.envelope.op_id);
                        self.record_rejected_op(&item.envelope, &err);
                    }
                }
                Err(err) => {
                    // Record per-entry failure and keep going so one bad entry never blocks sync.
                    self.quarantine_retry_errors.push(QuarantinedOp {
                        op_id: item.envelope.op_id,
                        record_id: item.envelope.record_id,
                        server_seq: item.envelope.server_seq,
                        reason: err.to_string(),
                    });
                }
            }
        }
        Ok(recovered)
    }

    /// Explicitly discards a permanently unrecoverable op from durable quarantine storage.
    pub fn discard_quarantined_op(&mut self, op_id: OpId) -> Result<bool, CadenceError> {
        self.quarantined_ops.retain(|q| q.op_id != op_id);
        self.store
            .delete_quarantined_op(self.opus_id, self.octave_id, op_id)
    }

    /// Lists all queued blind-relay `ShredRecord` op purges awaiting remote acknowledgement.
    pub fn pending_purges(&self) -> Result<Vec<PendingRecordPurge>, CadenceError> {
        self.store.list_pending_purges(self.opus_id, self.octave_id)
    }

    /// Configures a custom presence expiration TTL in milliseconds.
    #[must_use]
    pub fn with_presence_ttl_ms(mut self, ttl_ms: u64) -> Self {
        self.presence = PresenceTracker::new(ttl_ms);
        self
    }

    /// Returns a reference to the underlying storage adapter.
    pub const fn store(&self) -> &S {
        &self.store
    }

    /// Returns this engine's `OpusId`.
    pub const fn opus_id(&self) -> OpusId {
        self.opus_id
    }

    /// Returns this engine's `OctaveId`.
    pub const fn octave_id(&self) -> OctaveId {
        self.octave_id
    }

    /// Returns this engine's `DeviceId`.
    pub const fn device_id(&self) -> DeviceId {
        self.device_id
    }

    /// Registers a synchronous change listener fired after local commits, `UnitOfWork::save_changes`,
    /// and remote sync merges.
    pub fn on_change<F>(&mut self, listener: F) -> ChangeListenerId
    where
        F: Fn(&ChangeEvent) + Send + Sync + 'static,
    {
        self.hooks.add(listener)
    }

    /// Unregisters a previously registered change listener.
    pub fn remove_change_listener(&mut self, id: ChangeListenerId) -> bool {
        self.hooks.remove(id)
    }

    /// Registers a device-local $O(1)$ equality index on `(collection, field)` and immediately
    /// backfills it from existing active records in storage.
    ///
    /// Strictly local in memory (never synced to the blind server).
    pub fn index_field(
        &mut self,
        collection: &str,
        field: &str,
        epoch_key: &EpochKey,
    ) -> Result<usize, CadenceError> {
        self.index.register_field(collection, field);
        let records = self.query_records(Some(collection), RecordFilter::Active, epoch_key)?;
        let count = records.len();
        for rec in &records {
            self.index.upsert_record(rec);
        }
        Ok(count)
    }

    /// Registers a device-local full-text inverted + prefix search index on `collection` and
    /// immediately backfills all active records. Passing an empty `fields` slice indexes every
    /// `Text` and `CollaborativeText` field in `collection`.
    pub fn index_full_text(
        &mut self,
        collection: &str,
        fields: &[&str],
        epoch_key: &EpochKey,
    ) -> Result<usize, CadenceError> {
        self.search_index.register(collection, fields);
        let records = self.query_records(Some(collection), RecordFilter::Active, epoch_key)?;
        let count = records.len();
        for rec in &records {
            self.search_index.upsert_record(rec);
        }
        Ok(count)
    }

    /// Searches the device-local full-text index for `collection`, returning ranked [`SearchHit`]s
    /// without decrypting non-matching records.
    pub fn search_hits(
        &self,
        collection: &str,
        query: &str,
        mode: SearchMode,
        limit: usize,
    ) -> Vec<SearchHit> {
        self.search_index.search(collection, query, mode, limit)
    }

    /// Executes a ranked full-text search on `collection` and decrypts only the matching records.
    pub fn search_records(
        &self,
        collection: &str,
        query: &str,
        mode: SearchMode,
        limit: usize,
        epoch_key: &EpochKey,
    ) -> Result<Vec<(RecordState, SearchHit)>, CadenceError> {
        let hits = self.search_index.search(collection, query, mode, limit);
        let mut out = Vec::with_capacity(hits.len());
        for hit in hits {
            if let Some(rec) = self.get_record(hit.record_id, epoch_key)?
                && rec.matches_filter(RecordFilter::Active)
            {
                out.push((rec, hit));
            }
        }
        Ok(out)
    }

    /// Executes a ranked full-text search and hydrates matching strongly-typed [`CantusEntity`] items.
    pub fn search_entities<T: CantusEntity>(
        &self,
        query: &str,
        mode: SearchMode,
        limit: usize,
        epoch_key: &EpochKey,
    ) -> Result<Vec<(T, SearchHit)>, CadenceError> {
        let matched = self.search_records(T::COLLECTION, query, mode, limit, epoch_key)?;
        let mut out = Vec::with_capacity(matched.len());
        for (rec, hit) in matched {
            out.push((T::from_record(&EntityReader::new(&rec))?, hit));
        }
        Ok(out)
    }

    /// Exports this `Octave` into a framed, independently authenticated `.cantus` [`crate::OctaveArchive`].
    pub fn export_octave_archive(
        &self,
        source_epoch_key: &EpochKey,
        options: ArchiveExportOptions,
        seal_key: &ArchiveKey<'_>,
        now_ms: u64,
    ) -> Result<(Vec<u8>, ArchiveHeader), CadenceError> {
        crate::service::archive::export_octave_archive(
            self,
            source_epoch_key,
            options,
            seal_key,
            now_ms,
        )
    }

    /// Verifies, decrypts, and restores a `.cantus` [`crate::OctaveArchive`] into this engine.
    pub fn import_octave_archive(
        &mut self,
        archive_bytes: &[u8],
        open_key: &ArchiveKey<'_>,
        target_epoch_key: &EpochKey,
        mode: ImportMode,
    ) -> Result<ImportSummary, CadenceError> {
        crate::service::archive::import_octave_archive(
            self,
            archive_bytes,
            open_key,
            target_epoch_key,
            mode,
        )
    }

    /// Exports decrypted records matching `filter` as a clean, zero-lock-in RFC 8259 UTF-8 JSON document.
    pub fn export_octave_json(
        &self,
        epoch_key: &EpochKey,
        filter: RecordFilter,
        now_ms: u64,
    ) -> Result<String, CadenceError> {
        crate::service::archive::export_octave_json(self, epoch_key, filter, now_ms)
    }

    /// Starts a fluent [`RecordQuery`] over `collection` (defaults to `RecordFilter::Active`).
    pub fn query<'a>(&'a self, collection: &str, epoch_key: &'a EpochKey) -> RecordQuery<'a, S> {
        RecordQuery::new(self, Some(collection), epoch_key)
    }

    /// Returns a read-only [`TypedCollection`] view scoped to `T::COLLECTION`.
    pub const fn collection<'a, T: CantusEntity>(
        &'a self,
        epoch_key: &'a EpochKey,
    ) -> TypedCollection<'a, S, T> {
        TypedCollection::new(self, epoch_key)
    }

    /// Returns a mutable [`TypedCollectionMut`] view supporting queries and saves.
    pub const fn collection_mut<'a, T: CantusEntity>(
        &'a mut self,
        epoch_key: &'a EpochKey,
    ) -> TypedCollectionMut<'a, S, T> {
        TypedCollectionMut::new(self, epoch_key)
    }

    /// Starts an atomic batched [`UnitOfWork`] (`SaveChanges()` semantics).
    pub const fn begin_unit_of_work<'a>(
        &'a mut self,
        epoch_key: &'a EpochKey,
        now_ms: u64,
    ) -> UnitOfWork<'a, S> {
        UnitOfWork::new(self, epoch_key, now_ms)
    }

    /// Saves a strongly-typed [`CantusEntity`] atomically using dirty-field diffing.
    pub fn save_entity<T: CantusEntity>(
        &mut self,
        entity: &T,
        epoch_key: &EpochKey,
        now_ms: u64,
    ) -> Result<SaveSummary, CadenceError> {
        let mut uow = self.begin_unit_of_work(epoch_key, now_ms);
        uow.save(entity);
        uow.save_changes()
    }

    /// Fetches and hydrates one active [`CantusEntity`] (`Ok(None)` if missing, trashed, or shredded).
    pub fn get_entity<T: CantusEntity>(
        &self,
        record_id: RecordId,
        epoch_key: &EpochKey,
    ) -> Result<Option<T>, CadenceError> {
        self.get_entity_with_filter(record_id, RecordFilter::Active, epoch_key)
    }

    /// Fetches and hydrates one [`CantusEntity`] matching `filter`.
    pub fn get_entity_with_filter<T: CantusEntity>(
        &self,
        record_id: RecordId,
        filter: RecordFilter,
        epoch_key: &EpochKey,
    ) -> Result<Option<T>, CadenceError> {
        let Some(rec) = self.get_record(record_id, epoch_key)? else {
            return Ok(None);
        };
        if rec.collection != T::COLLECTION || !rec.matches_filter(filter) {
            return Ok(None);
        }
        Ok(Some(T::from_record(&EntityReader::new(&rec))?))
    }

    pub(crate) fn tick_clock(&mut self, now_ms: u64) -> Result<Hlc, CadenceError> {
        Ok(self.clock.tick(now_ms)?)
    }

    pub(crate) fn lookup_indexed_eq(
        &self,
        collection: &str,
        field: &str,
        value: &FieldValue,
    ) -> Option<Vec<RecordId>> {
        self.index.lookup_eq(collection, field, value)
    }

    pub(crate) fn update_index_for_record(&mut self, state: &RecordState) {
        self.index.upsert_record(state);
        self.search_index.upsert_record(state);
    }

    pub(crate) fn emit_change(&self, event: &ChangeEvent) {
        self.hooks.emit(event);
    }

    /// Sets a scalar field locally (offline-ready) using `policy` (`LastWriteWins` or `PreserveConflicts`).
    #[allow(clippy::too_many_arguments)]
    pub fn set_field(
        &mut self,
        record_id: RecordId,
        collection: &str,
        field: &str,
        value: FieldValue,
        policy: ConflictPolicy,
        epoch_key: &EpochKey,
        now_ms: u64,
    ) -> Result<EncryptedOpEnvelope, CadenceError> {
        let base_hlc = self
            .get_record(record_id, epoch_key)?
            .and_then(|rec| rec.fields.get(field).map(|cell| cell.updated_at));
        let hlc = self.clock.tick(now_ms)?;
        let op = SyncOp {
            opus_id: self.opus_id,
            octave_id: self.octave_id,
            record_id,
            collection: collection.to_owned(),
            hlc,
            kind: SyncOpKind::SetField {
                field: field.to_owned(),
                value,
                policy,
                resolve_conflicts: false,
                base_hlc,
            },
        };
        self.record_and_apply_local_op(&op, epoch_key)
    }

    /// Explicitly resolves retained conflicts on a `PreserveConflicts` field to `winning_value`.
    pub fn resolve_field_conflict(
        &mut self,
        record_id: RecordId,
        collection: &str,
        field: &str,
        winning_value: FieldValue,
        epoch_key: &EpochKey,
        now_ms: u64,
    ) -> Result<EncryptedOpEnvelope, CadenceError> {
        let base_hlc = self
            .get_record(record_id, epoch_key)?
            .and_then(|rec| rec.fields.get(field).map(|cell| cell.updated_at));
        let hlc = self.clock.tick(now_ms)?;
        let op = SyncOp {
            opus_id: self.opus_id,
            octave_id: self.octave_id,
            record_id,
            collection: collection.to_owned(),
            hlc,
            kind: SyncOpKind::SetField {
                field: field.to_owned(),
                value: winning_value,
                policy: ConflictPolicy::PreserveConflicts,
                resolve_conflicts: true,
                base_hlc,
            },
        };
        self.record_and_apply_local_op(&op, epoch_key)
    }

    /// Inserts `text` into a collaborative `TextCrdt` field at visible offset `visible_pos`.
    #[allow(clippy::too_many_arguments)]
    pub fn insert_text(
        &mut self,
        record_id: RecordId,
        collection: &str,
        field: &str,
        visible_pos: usize,
        text: &str,
        epoch_key: &EpochKey,
        now_ms: u64,
    ) -> Result<EncryptedOpEnvelope, CadenceError> {
        let hlc = self.clock.tick(now_ms)?;
        let mut state = self.load_or_init_record(record_id, collection, hlc, epoch_key)?;
        if state.is_shredded() {
            return Err(CadenceError::RecordShredded);
        }

        let text_ops = if let Some(cell) = state.fields.get_mut(field) {
            match &mut cell.value {
                FieldValue::CollaborativeText(crdt) => crdt.insert_str(visible_pos, text, hlc),
                _ => return Err(CadenceError::FieldTypeMismatch),
            }
        } else {
            let mut crdt = TextCrdt::new();
            crdt.insert_str(visible_pos, text, hlc)
        };

        let op = SyncOp {
            opus_id: self.opus_id,
            octave_id: self.octave_id,
            record_id,
            collection: collection.to_owned(),
            hlc,
            kind: SyncOpKind::TextDelta {
                field: field.to_owned(),
                ops: text_ops,
            },
        };
        self.record_and_apply_local_op(&op, epoch_key)
    }

    /// Deletes `count` visible characters starting at `visible_pos` from a collaborative `TextCrdt` field.
    #[allow(clippy::too_many_arguments)]
    pub fn delete_text(
        &mut self,
        record_id: RecordId,
        collection: &str,
        field: &str,
        visible_pos: usize,
        count: usize,
        epoch_key: &EpochKey,
        now_ms: u64,
    ) -> Result<EncryptedOpEnvelope, CadenceError> {
        let hlc = self.clock.tick(now_ms)?;
        let mut state = self.load_or_init_record(record_id, collection, hlc, epoch_key)?;
        if state.is_shredded() {
            return Err(CadenceError::RecordShredded);
        }

        let text_ops = match state.fields.get_mut(field) {
            Some(cell) => match &mut cell.value {
                FieldValue::CollaborativeText(crdt) => crdt.delete_range(visible_pos, count),
                _ => return Err(CadenceError::FieldTypeMismatch),
            },
            None => return Err(CadenceError::NotFound),
        };

        let op = SyncOp {
            opus_id: self.opus_id,
            octave_id: self.octave_id,
            record_id,
            collection: collection.to_owned(),
            hlc,
            kind: SyncOpKind::TextDelta {
                field: field.to_owned(),
                ops: text_ops,
            },
        };
        self.record_and_apply_local_op(&op, epoch_key)
    }

    /// Soft-deletes `record_id` (moves to Trash while preserving field contents & concurrent offline edits).
    pub fn soft_delete(
        &mut self,
        record_id: RecordId,
        collection: &str,
        epoch_key: &EpochKey,
        now_ms: u64,
    ) -> Result<EncryptedOpEnvelope, CadenceError> {
        let hlc = self.clock.tick(now_ms)?;
        let op = SyncOp {
            opus_id: self.opus_id,
            octave_id: self.octave_id,
            record_id,
            collection: collection.to_owned(),
            hlc,
            kind: SyncOpKind::SoftDelete,
        };
        self.record_and_apply_local_op(&op, epoch_key)
    }

    /// Restores a previously soft-deleted record from Trash (unless permanently shredded).
    pub fn restore_from_trash(
        &mut self,
        record_id: RecordId,
        collection: &str,
        epoch_key: &EpochKey,
        now_ms: u64,
    ) -> Result<EncryptedOpEnvelope, CadenceError> {
        let hlc = self.clock.tick(now_ms)?;
        let op = SyncOp {
            opus_id: self.opus_id,
            octave_id: self.octave_id,
            record_id,
            collection: collection.to_owned(),
            hlc,
            kind: SyncOpKind::RestoreFromTrash,
        };
        self.record_and_apply_local_op(&op, epoch_key)
    }

    /// Permanently hard-deletes and crypto-shreds `record_id`, atomically purging prior encrypted
    /// ops locally and emitting a permanent tombstone that drops all late offline edits forever.
    pub fn shred_record(
        &mut self,
        record_id: RecordId,
        collection: &str,
        epoch_key: &EpochKey,
        now_ms: u64,
    ) -> Result<EncryptedOpEnvelope, CadenceError> {
        let hlc = self.clock.tick(now_ms)?;
        let op = SyncOp {
            opus_id: self.opus_id,
            octave_id: self.octave_id,
            record_id,
            collection: collection.to_owned(),
            hlc,
            kind: SyncOpKind::ShredRecord,
        };
        self.record_and_apply_local_op(&op, epoch_key)
    }

    /// Permanently crypto-shreds all `Trashed` records (optionally scoped to `collection` and/or
    /// `older_than_ms` based on each record's `trashed_at` HLC timestamp) in one atomic batch.
    ///
    /// Returns the number of records permanently purged from Trash.
    pub fn empty_trash(
        &mut self,
        collection: Option<&str>,
        older_than_ms: Option<u64>,
        epoch_key: &EpochKey,
        now_ms: u64,
    ) -> Result<usize, CadenceError> {
        let trashed = self.query_records(collection, RecordFilter::Trashed, epoch_key)?;
        let targets: Vec<(RecordId, String)> = trashed
            .into_iter()
            .filter(|rec| {
                older_than_ms.is_none_or(|cutoff| {
                    rec.trashed_at.is_some_and(|hlc| hlc.physical_ms <= cutoff)
                })
            })
            .map(|rec| (rec.record_id, rec.collection))
            .collect();
        let count = targets.len();
        if count == 0 {
            return Ok(0);
        }
        let mut uow = self.begin_unit_of_work(epoch_key, now_ms);
        for (id, col) in targets {
            uow.shred_record(id, &col);
        }
        let _ = uow.save_changes()?;
        Ok(count)
    }

    /// Loads and decrypts one materialized record (returns `None` if never created).
    pub fn get_record(
        &self,
        record_id: RecordId,
        epoch_key: &EpochKey,
    ) -> Result<Option<RecordState>, CadenceError> {
        let Some(row) = self.store.get_record_snapshot(record_id)? else {
            return Ok(None);
        };
        Ok(Some(self.open_snapshot_row(&row, epoch_key)?))
    }

    /// Queries records in `collection` using the global soft-delete [`RecordFilter`].
    ///
    /// Defaults to [`RecordFilter::Active`] (hiding trashed items); shredded records are never returned.
    pub fn query_records(
        &self,
        collection: Option<&str>,
        filter: RecordFilter,
        epoch_key: &EpochKey,
    ) -> Result<Vec<RecordState>, CadenceError> {
        let rows =
            self.store
                .list_record_snapshots(self.opus_id, self.octave_id, collection, filter)?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let state = self.open_snapshot_row(&row, epoch_key)?;
            if state.matches_filter(filter) {
                out.push(state);
            }
        }
        Ok(out)
    }

    /// Synchronizes local encrypted ops with any blind [`SyncTransport`] (cloud relay or LAN peer).
    pub fn sync_with<T: SyncTransport>(
        &mut self,
        transport: &T,
        cursor_key: &str,
        epoch_key: &EpochKey,
        now_ms: u64,
    ) -> Result<SyncSummary, CadenceError> {
        // 1. Push local unsynced encrypted ops in size-bounded chunks so large offline backlogs
        //    or archive imports never exceed the 16 MiB wire frame limit.
        let unsynced = self.store.list_unsynced_ops(self.opus_id, self.octave_id)?;
        let mut pushed_ops = 0usize;
        let mut idx = 0usize;
        while idx < unsynced.len() {
            let start = idx;
            let mut batch_bytes = 0usize;
            while idx < unsynced.len() && (idx - start) < MAX_PUSH_BATCH_OPS {
                let op_bytes = unsynced[idx].fermata_envelope.len().saturating_add(128);
                if idx > start && batch_bytes.saturating_add(op_bytes) > MAX_PUSH_BATCH_BYTES {
                    break;
                }
                batch_bytes = batch_bytes.saturating_add(op_bytes);
                idx += 1;
            }
            let chunk = &unsynced[start..idx];
            let acks = transport.push_ops(self.opus_id, self.octave_id, chunk)?;
            for (op_id, seq) in acks {
                self.store.mark_op_synced(op_id, seq)?;
                pushed_ops += 1;
            }
            // Queue blind-relay op purges durably before calling the relay so transient transport
            // failures never drop remote ciphertext purging or abort the pull phase.
            for env in chunk {
                if env.is_shred {
                    self.store.queue_pending_purge(&PendingRecordPurge {
                        opus_id: self.opus_id,
                        octave_id: self.octave_id,
                        record_id: env.record_id,
                        keep_op_id: env.op_id,
                    })?;
                }
            }
        }

        // 1b. Drain any queued blind-relay purges; track consecutive retry counts and surface
        //     failures in `SyncSummary` + `last_purge_errors()` without blocking remote pulls.
        let pending_purge_failures = self.drain_pending_purges(transport, now_ms)?;

        // 2. Retry any previously quarantined remote ops under the caller's current epoch key,
        //    historical keyring, and clock, then pull new remote ops past our cursor and merge
        //    deterministically. Wrong-epoch or clock-skewed remote ops are durably quarantined
        //    rather than stalling the Octave cursor forever; ops that fail authentication under
        //    a held key are rejected outright; local storage or transport failures still
        //    propagate. The cursor never advances past an op that was neither applied, rejected,
        //    nor durably quarantined.
        let mut cursor = self.store.get_sync_cursor(cursor_key)?;
        let mut applied_remote_ops = self.retry_quarantined_ops(epoch_key, now_ms)?;
        let failed_quarantine_retries = self.quarantine_retry_errors.len();
        let mut quarantined_ops = 0usize;

        loop {
            let batch = transport.pull_ops(
                self.opus_id,
                self.octave_id,
                cursor,
                DEFAULT_PULL_BATCH_LIMIT,
            )?;
            if batch.is_empty() {
                break;
            }
            let batch_len = batch.len();
            let prev_cursor = cursor;
            for env in batch {
                match self.ingest_remote_op(&env, epoch_key, now_ms) {
                    Ok(true) => applied_remote_ops += 1,
                    Ok(false) => {}
                    Err(err) if is_rejected_remote_error(&err) => {
                        self.record_rejected_op(&env, &err);
                    }
                    Err(err) if is_quarantinable_remote_error(&err) => {
                        if !self.record_quarantined_op(&env, &err, now_ms)? {
                            // Quarantine is at capacity: stop BEFORE this op so it is pulled
                            // again once the app frees space, instead of silently losing it.
                            self.store.set_sync_cursor(
                                cursor_key,
                                self.opus_id,
                                self.octave_id,
                                cursor,
                            )?;
                            return Err(CadenceError::QuarantineFull);
                        }
                        quarantined_ops += 1;
                    }
                    Err(err) => {
                        self.store.set_sync_cursor(
                            cursor_key,
                            self.opus_id,
                            self.octave_id,
                            cursor,
                        )?;
                        return Err(err);
                    }
                }
                if let Some(seq) = env.server_seq
                    && seq > cursor
                {
                    cursor = seq;
                }
            }
            self.store
                .set_sync_cursor(cursor_key, self.opus_id, self.octave_id, cursor)?;
            // Guard against a misbehaving relay returning full batches with `server_seq <= cursor`.
            if batch_len < DEFAULT_PULL_BATCH_LIMIT || cursor == prev_cursor {
                break;
            }
        }

        Ok(SyncSummary {
            pushed_ops,
            applied_remote_ops,
            quarantined_ops,
            rejected_ops: self.rejected_op_count,
            failed_quarantine_retries,
            pending_purge_failures,
            new_cursor: cursor,
        })
    }

    /// Ingests a single remote encrypted op directly (works for push streams, LAN P2P, or USB files).
    pub fn ingest_remote_op(
        &mut self,
        env: &EncryptedOpEnvelope,
        epoch_key: &EpochKey,
        now_ms: u64,
    ) -> Result<bool, CadenceError> {
        if env.opus_id != self.opus_id || env.octave_id != self.octave_id {
            return Err(CadenceError::InvalidOperation);
        }
        if self.store.has_op(env.record_id, env.op_id)? {
            return Ok(false);
        }

        // Open remote op using active epoch key or registered historical keyring first so any
        // remote decryption error is cleanly distinguished from local snapshot key mismatches.
        let op = self.open_op_envelope(env, epoch_key)?;
        if op.opus_id != env.opus_id
            || op.octave_id != env.octave_id
            || op.record_id != env.record_id
            || op.hlc != env.hlc
        {
            return Err(CadenceError::InvalidOperation);
        }
        let _ = self
            .clock
            .receive(op.hlc, now_ms, self.max_clock_drift_ms)?;

        // Check if record is already shredded locally without needing to decrypt a shredded row.
        if let Some(row) = self.store.get_record_snapshot(op.record_id)?
            && row.shredded
            && !matches!(op.kind, SyncOpKind::ShredRecord)
        {
            return Ok(false);
        }

        self.commit_op_and_snapshot_inner(env, &op, epoch_key, ChangeSource::RemoteSync, true)?;
        Ok(true)
    }

    /// Encrypts and broadcasts an ephemeral cursor/selection update over `SyncChannel::EphemeralPresence`.
    ///
    /// Never writes to `CadenceStore` or durable op logs.
    pub fn publish_presence<T: SyncTransport>(
        &self,
        transport: &T,
        update: &PresenceUpdate,
        epoch_key: &EpochKey,
    ) -> Result<(), CadenceError> {
        let frame = update.seal(epoch_key)?;
        transport.broadcast_presence(&frame)
    }

    /// Polls and decrypts incoming ephemeral presence frames, pruning expired cursors.
    pub fn poll_presence<T: SyncTransport>(
        &mut self,
        transport: &T,
        epoch_key: &EpochKey,
        now_ms: u64,
    ) -> Result<usize, CadenceError> {
        let frames = transport.poll_presence(self.opus_id, self.octave_id, self.device_id)?;
        let mut received = 0usize;
        for frame in frames {
            if let Ok(update) = frame.open(epoch_key) {
                self.presence.upsert(update);
                received += 1;
            }
        }
        self.presence.prune_expired(now_ms);
        Ok(received)
    }

    /// Returns all currently active (non-expired) remote cursors on `record_id`.
    pub fn active_cursors(&self, record_id: RecordId, now_ms: u64) -> Vec<&PresenceUpdate> {
        self.presence.active_for_record(record_id, now_ms)
    }

    /// Splits and encrypts a binary attachment into content-addressed chunks stored locally.
    pub fn store_attachment(
        &self,
        data: &[u8],
        epoch_key: &EpochKey,
        chunk_size: usize,
    ) -> Result<BlobManifest, CadenceError> {
        let (manifest, chunks) =
            seal_blob_chunks(self.opus_id, self.octave_id, data, epoch_key, chunk_size)?;
        for chunk in chunks {
            self.store.save_blob_chunk(&chunk)?;
        }
        Ok(manifest)
    }

    /// Uploads all local chunks referenced by `manifest` to a blind [`SyncTransport`].
    pub fn push_attachment_chunks<T: SyncTransport>(
        &self,
        transport: &T,
        manifest: &BlobManifest,
    ) -> Result<usize, CadenceError> {
        let mut uploaded = 0usize;
        for hash in &manifest.chunk_hashes {
            let chunk = self
                .store
                .get_blob_chunk(hash)?
                .ok_or(CadenceError::MissingBlobChunk(*hash))?;
            transport.put_blob_chunk(&chunk)?;
            uploaded += 1;
        }
        Ok(uploaded)
    }

    /// Reassembles and verifies an encrypted attachment, lazily fetching any missing chunks from
    /// `transport` and caching them locally for offline reuse.
    pub fn load_attachment<T: SyncTransport>(
        &self,
        transport: Option<&T>,
        manifest: &BlobManifest,
        epoch_key: &EpochKey,
    ) -> Result<Vec<u8>, CadenceError> {
        open_blob_chunks(self.opus_id, self.octave_id, manifest, epoch_key, |hash| {
            if let Some(local) = self.store.get_blob_chunk(hash)? {
                return Ok(Some(local));
            }
            let Some(remote) = transport else {
                return Ok(None);
            };
            let fetched = remote.fetch_blob_chunk(self.opus_id, self.octave_id, hash)?;
            if let Some(chunk) = &fetched {
                self.store.save_blob_chunk(chunk)?;
            }
            Ok(fetched)
        })
    }

    fn drain_pending_purges<T: SyncTransport>(
        &mut self,
        transport: &T,
        now_ms: u64,
    ) -> Result<usize, CadenceError> {
        self.last_purge_errors.clear();
        let mut pending_purge_failures = 0usize;
        for pending in self
            .store
            .list_pending_purges(self.opus_id, self.octave_id)?
        {
            let backoff = self.purge_attempts.get(&pending.record_id).copied();
            let attempts = backoff.map_or(0, |b| b.attempts);
            if backoff.is_some_and(|b| !b.is_due(now_ms)) {
                // Still pending: retried indefinitely, but with exponential backoff.
                pending_purge_failures += 1;
                self.last_purge_errors.push((
                    pending.record_id,
                    format!(
                        "blind-relay purge backing off after {attempts} consecutive failed attempts"
                    ),
                ));
                continue;
            }
            match transport.purge_record_ops(
                pending.opus_id,
                pending.octave_id,
                pending.record_id,
                pending.keep_op_id,
            ) {
                Ok(_) => {
                    let _ = self.store.clear_pending_purge(
                        pending.opus_id,
                        pending.octave_id,
                        pending.record_id,
                    )?;
                    self.purge_attempts.remove(&pending.record_id);
                }
                Err(err) => {
                    let _ = self.purge_attempts.insert(
                        pending.record_id,
                        PurgeBackoff {
                            attempts: attempts.saturating_add(1),
                            last_attempt_ms: now_ms,
                        },
                    );
                    pending_purge_failures += 1;
                    self.last_purge_errors
                        .push((pending.record_id, err.to_string()));
                }
            }
        }
        Ok(pending_purge_failures)
    }

    fn record_rejected_op(&mut self, env: &EncryptedOpEnvelope, err: &CadenceError) {
        self.rejected_op_count += 1;
        if self.rejected_ops.len() >= MAX_QUARANTINED_OPS {
            self.rejected_ops.remove(0);
        }
        self.rejected_ops.push(QuarantinedOp {
            op_id: env.op_id,
            record_id: env.record_id,
            server_seq: env.server_seq,
            reason: err.to_string(),
        });
    }

    /// Durably quarantines `env`; returns `Ok(false)` (recording nothing) when the per-Octave
    /// quarantine is at capacity so the caller never advances past an unstored op.
    fn record_quarantined_op(
        &mut self,
        env: &EncryptedOpEnvelope,
        err: &CadenceError,
        now_ms: u64,
    ) -> Result<bool, CadenceError> {
        let reason = err.to_string();
        if !self.store.save_quarantined_op(&QuarantinedOpEnvelope {
            envelope: env.clone(),
            reason: reason.clone(),
            quarantined_at_ms: now_ms,
        })? {
            return Ok(false);
        }
        self.quarantined_ops.retain(|q| q.op_id != env.op_id);
        if self.quarantined_ops.len() >= MAX_QUARANTINED_OPS {
            self.quarantined_ops.remove(0);
        }
        self.quarantined_ops.push(QuarantinedOp {
            op_id: env.op_id,
            record_id: env.record_id,
            server_seq: env.server_seq,
            reason,
        });
        Ok(true)
    }

    fn record_and_apply_local_op(
        &mut self,
        op: &SyncOp,
        epoch_key: &EpochKey,
    ) -> Result<EncryptedOpEnvelope, CadenceError> {
        let env = op.seal(epoch_key, PaddingProfile::Bucket256)?;
        self.commit_op_and_snapshot(&env, op, epoch_key, ChangeSource::Local)?;
        Ok(env)
    }

    fn load_or_init_record(
        &self,
        record_id: RecordId,
        collection: &str,
        hlc: Hlc,
        epoch_key: &EpochKey,
    ) -> Result<RecordState, CadenceError> {
        if let Some(existing) = self.get_record(record_id, epoch_key)? {
            Ok(existing)
        } else {
            Ok(RecordState::new(
                self.opus_id,
                self.octave_id,
                record_id,
                collection,
                hlc,
            ))
        }
    }

    fn commit_op_and_snapshot(
        &mut self,
        env: &EncryptedOpEnvelope,
        op: &SyncOp,
        epoch_key: &EpochKey,
        source: ChangeSource,
    ) -> Result<(), CadenceError> {
        self.commit_op_and_snapshot_inner(env, op, epoch_key, source, false)
    }

    fn commit_op_and_snapshot_inner(
        &mut self,
        env: &EncryptedOpEnvelope,
        op: &SyncOp,
        epoch_key: &EpochKey,
        source: ChangeSource,
        local_decrypt_is_storage_err: bool,
    ) -> Result<(), CadenceError> {
        let mut state = match self.load_or_init_record(
            op.record_id,
            &op.collection,
            op.hlc,
            epoch_key,
        ) {
            Ok(s) => s,
            Err(CadenceError::Fermata(FermataError::RecipientNotFound))
                if local_decrypt_is_storage_err =>
            {
                // The local snapshot is sealed under an epoch key that is not registered yet:
                // the remote op is fine and applies once the key is added, so surface a
                // dedicated quarantinable error instead of wedging every later sync.
                return Err(CadenceError::LocalSnapshotKeyMissing);
            }
            Err(CadenceError::Fermata(err)) if local_decrypt_is_storage_err => {
                // Never misclassify a corrupted local snapshot as a bad remote op.
                return Err(CadenceError::Storage(format!(
                    "local snapshot unreadable under active epoch key or historical keyring: {err}"
                )));
            }
            Err(err) => return Err(err),
        };

        let (kind, changed_fields) = match &op.kind {
            SyncOpKind::SetField {
                field,
                value,
                policy,
                resolve_conflicts,
                base_hlc,
            } => {
                state.apply_set_field_causal(
                    field,
                    value.clone(),
                    op.hlc,
                    *policy,
                    *resolve_conflicts,
                    *base_hlc,
                );
                (ChangeKind::Upserted, vec![field.clone()])
            }
            SyncOpKind::TextDelta { field, ops } => {
                state.apply_text_ops(field, ops, op.hlc)?;
                (ChangeKind::Upserted, vec![field.clone()])
            }
            SyncOpKind::SoftDelete => {
                state.apply_soft_delete(op.hlc);
                (ChangeKind::SoftDeleted, Vec::new())
            }
            SyncOpKind::RestoreFromTrash => {
                state.apply_restore(op.hlc);
                (ChangeKind::Restored, Vec::new())
            }
            SyncOpKind::ShredRecord => {
                state.apply_shred(op.hlc);
                (ChangeKind::Shredded, Vec::new())
            }
        };

        let row = match encode_snapshot_row(&state, epoch_key) {
            Ok(r) => r,
            Err(err) if local_decrypt_is_storage_err => {
                // Never misclassify a local snapshot re-seal error (e.g., record exceeding the
                // 16 MiB field limit) as a rejected remote op that silently drops valid data.
                return Err(CadenceError::Storage(format!(
                    "local snapshot re-encryption failed: {err}"
                )));
            }
            Err(err) => return Err(err),
        };
        let purges = if matches!(op.kind, SyncOpKind::ShredRecord) {
            vec![op.record_id]
        } else {
            Vec::new()
        };
        self.store.commit_batch(
            &purges,
            core::slice::from_ref(env),
            core::slice::from_ref(&row),
        )?;
        // `commit_batch` already deleted quarantined envelopes for shredded records atomically;
        // a second fallible store call here could report failure after a successful commit.
        self.prune_in_memory_quarantine_for_records(&purges);
        self.index.upsert_record(&state);
        self.search_index.upsert_record(&state);
        self.hooks.emit(&ChangeEvent {
            record_id: state.record_id,
            collection: state.collection,
            kind,
            source,
            hlc: op.hlc,
            changed_fields,
        });
        Ok(())
    }
}

const fn is_quarantinable_remote_error(err: &CadenceError) -> bool {
    matches!(
        err,
        CadenceError::Fermata(_)
            | CadenceError::InvalidOperation
            | CadenceError::FieldTypeMismatch
            | CadenceError::LocalSnapshotKeyMissing
            | CadenceError::Tonic(cantus_tonic::TonicError::ClockDriftExceeded { .. })
    )
}

/// Returns `true` for a remote op that is permanently unrecoverable junk:
/// - `DecryptionFailed`: `open_op_envelope` matched a wrapped-key slot for an epoch key we hold
///   and AEAD authentication failed (tampered/corrupted ciphertext).
/// - `InvalidEnvelope` / `Codec(_)`: structurally malformed or truncated envelope framing/padding
///   that can never become valid under any future epoch key (keeps a hostile relay from filling
///   quarantine with garbage bytes to force `QuarantineFull`).
/// - `InvalidOperation`: structurally invalid op, mismatched metadata/shred flag, or remote write
///   sealed under a retired historical epoch key past its cutoff.
/// - Non-drift `TonicError` (`TrailingBytes`, `UnexpectedEof`, `ClockOverflow`, etc.): bad wire
///   encoding or abusive remote HLC counter that would otherwise stall the Octave cursor forever.
///
/// Unknown-key (`RecipientNotFound`), newer-protocol (`UnsupportedVersion` /
/// `UnsupportedCipherSuite`), clock drift (`ClockDriftExceeded`), and `LocalSnapshotKeyMissing`
/// errors remain quarantinable. Local snapshot decrypt/re-seal errors are wrapped as
/// `CadenceError::Storage` before reaching this classifier.
const fn is_rejected_remote_error(err: &CadenceError) -> bool {
    matches!(
        err,
        CadenceError::Fermata(
            FermataError::DecryptionFailed | FermataError::InvalidEnvelope | FermataError::Codec(_)
        ) | CadenceError::InvalidOperation
            | CadenceError::Tonic(
                cantus_tonic::TonicError::InvalidHex
                    | cantus_tonic::TonicError::UnexpectedEof
                    | cantus_tonic::TonicError::PayloadTooLarge { .. }
                    | cantus_tonic::TonicError::MaxDepthExceeded { .. }
                    | cantus_tonic::TonicError::UnexpectedTag { .. }
                    | cantus_tonic::TonicError::InvalidBool(_)
                    | cantus_tonic::TonicError::TrailingBytes(_)
                    | cantus_tonic::TonicError::InvalidIdentifier(_)
                    | cantus_tonic::TonicError::ClockOverflow
            )
    )
}

pub(crate) fn encode_snapshot_row(
    state: &RecordState,
    epoch_key: &EpochKey,
) -> Result<StoredRecordRow, CadenceError> {
    let fermata_snapshot = if state.is_shredded() {
        // Permanently shredded records carry no encrypted payload bytes (crypto-shredded).
        Vec::new()
    } else {
        let mut raw = state.to_canonical_bytes()?;
        let ctx = EnvelopeContext {
            opus_id: state.opus_id,
            octave_id: state.octave_id,
            record_id: state.record_id,
            version: SNAPSHOT_AAD_VERSION,
        };
        let sealed = VaultEnvelope::seal(
            &ctx,
            &raw,
            &[VaultRecipient::Epoch(epoch_key)],
            PaddingProfile::Bucket256,
        );
        cantus_tonic::secret::zeroize_slice(&mut raw);
        sealed?
    };

    let trashed_at_hlc = if state.is_trashed() {
        state.trashed_at.map(|h| h.to_bytes())
    } else {
        None
    };

    Ok(StoredRecordRow {
        record_id: state.record_id,
        opus_id: state.opus_id,
        octave_id: state.octave_id,
        collection: state.collection.clone(),
        trashed_at_hlc,
        shredded: state.is_shredded(),
        updated_at_hlc: state.updated_at.to_bytes(),
        fermata_snapshot,
    })
}

pub(crate) fn decode_snapshot_row(
    row: &StoredRecordRow,
    epoch_key: &EpochKey,
) -> Result<RecordState, CadenceError> {
    let updated_at = Hlc::from_bytes(&row.updated_at_hlc);
    if row.shredded {
        let mut tomb = RecordState::new(
            row.opus_id,
            row.octave_id,
            row.record_id,
            row.collection.clone(),
            updated_at,
        );
        tomb.shredded_at = Some(updated_at);
        return Ok(tomb);
    }

    let ctx = EnvelopeContext {
        opus_id: row.opus_id,
        octave_id: row.octave_id,
        record_id: row.record_id,
        version: SNAPSHOT_AAD_VERSION,
    };
    let mut pt = VaultEnvelope::open_with_epoch(&ctx, &row.fermata_snapshot, epoch_key)?;
    let state = RecordState::from_canonical_bytes(&pt);
    cantus_tonic::secret::zeroize_slice(&mut pt);
    state
}
