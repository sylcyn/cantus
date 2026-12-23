//! `CadenceEngine`: offline-first field & collaborative text CRDT mutations, two-stage soft-delete
//! / crypto-shred lifecycle, blind delta sync, ephemeral presence, and lazy chunked attachments.

use std::collections::{BTreeMap, VecDeque};
use std::sync::Mutex;

use cantus_fermata::{
    EnvelopeContext, EpochKey, FermataError, KeyId, PaddingProfile, VaultEnvelope, VaultRecipient,
    blake3_hash,
};
use cantus_tonic::hlc::DEFAULT_MAX_DRIFT_MS;
use cantus_tonic::{DeviceId, Hlc, OctaveId, OpusId, RecordFilter, RecordId, TonicError};

use crate::adapters::wire::MAX_WIRE_FRAME_LEN;

use crate::domain::blobs::{BlobManifest, open_blob_chunks, seal_blob_chunks};
use crate::domain::entity::{CantusEntity, EntityReader};
use crate::domain::ops::{EncryptedOpEnvelope, OpId, SyncOp, SyncOpKind};
use crate::domain::presence::{PresenceTracker, PresenceUpdate};
use crate::domain::record::{ConflictPolicy, FieldValue, RecordState};
use crate::domain::text_crdt::TextCrdt;
use crate::error::CadenceError;
use crate::outbox::Revisions;
use crate::ports::store::{
    CadenceStore, MAX_PERSISTED_QUARANTINE, PendingRecordPurge, QuarantinedOpEnvelope,
    StoredRecordRow,
};
use crate::ports::transport::{OP_ENVELOPE_OVERHEAD_BYTES, SyncTransport};
use crate::service::archive::{
    ArchiveExportOptions, ArchiveHeader, ArchiveKey, ImportMode, ImportSummary,
};
use crate::service::hooks::{ChangeEvent, ChangeHub, ChangeKind, ChangeListenerId, ChangeSource};
use crate::service::query::{LocalFieldIndex, RecordQuery, TypedCollection, TypedCollectionMut};
use crate::service::search::{LocalSearchIndex, SearchHit, SearchMode};
use crate::service::unit_of_work::{SaveSummary, UnitOfWork};

const SNAPSHOT_AAD_VERSION: u64 = 0x534e_4150; // "SNAP"
const DEFAULT_PULL_BATCH_LIMIT: usize = 512;
/// How often a write is prepared again because another process changed the record first.
pub(crate) const MAX_COMMIT_ATTEMPTS: usize = 16;
/// At most this many records keep remembered entity versions; remembering one more forgets the
/// versions of the least recently remembered record.
const MAX_REMEMBERED_ENTITY_RECORDS: usize = 4_096;
/// At most this many ids of records whose entity versions were forgotten for the cap are kept
/// (16 bytes each), so a save from an old handle of such a record still keeps stored text.
const MAX_EVICTED_ENTITY_RECORDS: usize = 65_536;
const MAX_PUSH_BATCH_OPS: usize = 512;
/// Maximum approximate encoded payload bytes per `push_ops` batch (8 MiB, well below the 16 MiB
/// wire frame limit so large offline backlogs or archive imports sync cleanly in chunks).
const MAX_PUSH_BATCH_BYTES: usize = 8 * 1024 * 1024;
/// Bound on each in-memory diagnostics list (same figure as the durable quarantine cap).
const MAX_QUARANTINED_OPS: usize = MAX_PERSISTED_QUARANTINE;
/// Largest stored op envelope that still fits one wire frame with its framing and transport
/// sealing overhead; anything bigger is skipped on push instead of blocking the queue.
const MAX_PUSHABLE_OP_BYTES: usize = MAX_WIRE_FRAME_LEN - 64 * 1024;
/// Upper bound on remote ops pulled by one [`CadenceEngine::sync_with`] call, so a relay feeding
/// an endless stream cannot keep the call from returning ([`SyncSummary::more_pending`] is set).
const MAX_PULLED_OPS_PER_SYNC: usize = 1 << 18;
/// Maximum sealed size in bytes (8 MiB) of a record snapshot that a local field or text write
/// may produce. Half of the 16 MiB a snapshot can hold, so concurrent edits from other devices
/// still merge into it.
pub const MAX_RECORD_SNAPSHOT_BYTES: usize = 8 * 1024 * 1024;
/// Default TTL (7 days) after which still-unrecoverable persisted quarantine entries expire on
/// sync so a hostile relay cannot wedge an Octave permanently with unknown-key filler.
pub const DEFAULT_QUARANTINE_TTL_MS: u64 = 7 * 24 * 60 * 60 * 1_000;
/// Consecutive failed blind-relay purge attempts retried on every sync before backing off.
const PURGE_IMMEDIATE_ATTEMPTS: u32 = 8;

struct HistoricalEpochKey {
    key: EpochKey,
    /// Advisory: remote ops sealed under this key are accepted when the author-chosen
    /// `op.hlc.physical_ms <= max_hlc_ms`.
    remote_cutoff_ms: Option<u64>,
    /// Remote ops sealed under this key are accepted when the relay assigned them a
    /// `server_seq <= max_server_seq`.
    remote_cutoff_seq: Option<u64>,
}

impl HistoricalEpochKey {
    /// Returns `true` when a remote op under this retired key is inside its acceptance policy.
    /// With neither cutoff registered the key only reads data already held locally.
    fn accepts_remote(&self, env: &EncryptedOpEnvelope, op: &SyncOp) -> bool {
        let by_seq = self
            .remote_cutoff_seq
            .is_some_and(|max| env.server_seq.is_some_and(|seq| seq <= max));
        let by_hlc = self
            .remote_cutoff_ms
            .is_some_and(|max| op.hlc.physical_ms <= max);
        by_seq || by_hlc
    }
}

/// How a failure to ingest one remote op is handled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RemoteOpVerdict {
    /// Proven junk: dropped for good and listed in [`CadenceEngine::last_rejected_ops`].
    Reject,
    /// Kept durably for a later retry. `evictable` marks envelopes nobody could authenticate.
    Quarantine { evictable: bool },
    /// A failure of this device (storage, transport), not of the op: the sync stops before it.
    LocalFailure,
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
    /// Number of local ops too large for one wire frame that were left out of the push so the
    /// rest of the queue could go through (inspect via [`CadenceEngine::last_push_errors`]).
    pub skipped_push_ops: usize,
    /// `true` when this call stopped pulling at its per-call op bound while the relay still had
    /// more to send; call [`CadenceEngine::sync_with`] again to continue.
    pub more_pending: bool,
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
    generation: u64,
    last_sync: Option<crate::service::watch::SyncAttempt>,
    quarantined_ops: Vec<QuarantinedOp>,
    quarantine_retry_errors: Vec<QuarantinedOp>,
    rejected_ops: Vec<QuarantinedOp>,
    rejected_op_count: usize,
    push_errors: Vec<QuarantinedOp>,
    purge_attempts: BTreeMap<RecordId, PurgeBackoff>,
    last_purge_errors: Vec<(RecordId, String)>,
    /// The last few field-value sets of each record handed to the app as a typed entity (or
    /// saved from one), oldest first, so an entity save only writes what the caller changed
    /// since the version it was loaded from, even when a newer version was loaded meanwhile.
    entity_baselines: Mutex<EntityBaselines>,
}

/// Remembered entity versions, for at most [`MAX_REMEMBERED_ENTITY_RECORDS`] records.
#[derive(Default)]
struct EntityBaselines {
    /// Increasing stamp of the latest remember.
    clock: u64,
    /// Each record's versions (oldest first) and the stamp of its latest remember.
    records: BTreeMap<RecordId, (u64, Vec<BTreeMap<String, FieldValue>>)>,
    /// Remembered records by the stamp of their latest remember, least recent first.
    by_stamp: BTreeMap<u64, RecordId>,
    /// Records whose versions were forgotten for the cap, oldest first.
    evicted: VecDeque<RecordId>,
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
            generation: 0,
            last_sync: None,
            quarantined_ops: Vec::new(),
            quarantine_retry_errors: Vec::new(),
            rejected_ops: Vec::new(),
            rejected_op_count: 0,
            push_errors: Vec::new(),
            purge_attempts: BTreeMap::new(),
            last_purge_errors: Vec::new(),
            entity_baselines: Mutex::new(EntityBaselines::default()),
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
    /// Local snapshots, locally stored ops, and archives sealed under `key` continue to decrypt
    /// cleanly and are re-sealed under the new active `EpochKey` on update. Remote ops sealed
    /// under `key` are never applied, so a removed member who retained an old key cannot forge
    /// new writes or shreds; they are **quarantined** with [`CadenceError::RetiredKeyWrite`]
    /// rather than dropped, so the in-flight backlog of a device that was offline during the
    /// rotation can still be accepted by registering a cutoff with
    /// [`Self::add_historical_key_with_seq_cutoff`] and syncing again. Such entries are in the
    /// bounded, evictable part of the quarantine; one evicted meanwhile is pulled from the relay
    /// again once the cutoff is registered.
    pub fn add_historical_key(&mut self, key: EpochKey) {
        self.insert_historical_key(key, None, None);
    }

    /// Fluent helper registering a historical [`EpochKey`] that decrypts local data and
    /// accepts in-flight remote ops timestamped at or before `max_hlc_ms` (`op.hlc.physical_ms <=
    /// max_hlc_ms`); see [`Self::add_historical_key_with_cutoff`] for why this is advisory.
    #[must_use]
    pub fn with_historical_key_with_cutoff(mut self, key: EpochKey, max_hlc_ms: u64) -> Self {
        self.add_historical_key_with_cutoff(key, max_hlc_ms);
        self
    }

    /// Registers a historical [`EpochKey`] that decrypts local data and accepts in-flight
    /// remote ops with `op.hlc.physical_ms <= max_hlc_ms`; later ones are quarantined with
    /// [`CadenceError::RetiredKeyWrite`].
    ///
    /// **Advisory only:** the HLC is chosen by the op's author, so a holder of the retired key
    /// can backdate a write to pass this cutoff. Prefer
    /// [`Self::add_historical_key_with_seq_cutoff`], whose bound the author cannot set.
    pub fn add_historical_key_with_cutoff(&mut self, key: EpochKey, max_hlc_ms: u64) {
        self.insert_historical_key(key, Some(max_hlc_ms), None);
    }

    /// Registers a historical [`EpochKey`] that decrypts local data and accepts remote ops the
    /// relay sequenced at or before `max_server_seq` (the relay log position at which the key
    /// was retired, e.g. [`SyncSummary::new_cursor`] of the last sync before rotation).
    ///
    /// The sequence number is assigned by the relay on ingestion, never by the op's author. Ops
    /// under `key` with a later `server_seq`, or with none at all (delivered outside a relay
    /// log), are quarantined with [`CadenceError::RetiredKeyWrite`].
    pub fn add_historical_key_with_seq_cutoff(&mut self, key: EpochKey, max_server_seq: u64) {
        self.insert_historical_key(key, None, Some(max_server_seq));
    }

    fn insert_historical_key(
        &mut self,
        key: EpochKey,
        remote_cutoff_ms: Option<u64>,
        remote_cutoff_seq: Option<u64>,
    ) {
        self.historical_keys.insert(
            key.key_id(),
            HistoricalEpochKey {
                key,
                remote_cutoff_ms,
                remote_cutoff_seq,
            },
        );
    }

    /// Returns the stored re-pull position for `cursor_key` (`0` = none), first rewinding
    /// `cursor` to it and clearing it when the keyring changed since it was recorded.
    fn rewind_for_new_keys(
        &self,
        cursor_key: &str,
        keyring: u64,
        cursor: &mut u64,
    ) -> Result<u64, CadenceError> {
        let refetch_from = self
            .store
            .get_sync_cursor(&format!("{cursor_key}#refetch"))?;
        if refetch_from == 0
            || self
                .store
                .get_sync_cursor(&format!("{cursor_key}#refetch-keys"))?
                == keyring
        {
            return Ok(refetch_from);
        }
        *cursor = (*cursor).min(refetch_from - 1);
        self.set_refetch_mark(cursor_key, keyring, 0)?;
        Ok(0)
    }

    /// Records `seq` as the relay position to pull again from once the keyring is no longer
    /// `keyring` (`seq == 0` clears it).
    fn set_refetch_mark(
        &self,
        cursor_key: &str,
        keyring: u64,
        seq: u64,
    ) -> Result<(), CadenceError> {
        self.store.set_sync_cursor(
            &format!("{cursor_key}#refetch-keys"),
            self.opus_id,
            self.octave_id,
            keyring,
        )?;
        self.store.set_sync_cursor(
            &format!("{cursor_key}#refetch"),
            self.opus_id,
            self.octave_id,
            seq,
        )
    }

    /// Identifies the set of keys, their remote acceptance cutoffs, and the protocol version
    /// able to open remote ops: when it changes, ops deferred under the old set may now open.
    fn keyring_fingerprint(&self, epoch_key: &EpochKey) -> u64 {
        let mut ids = Vec::with_capacity(32 + 16 * (self.historical_keys.len() + 1));
        ids.extend_from_slice(env!("CARGO_PKG_VERSION").as_bytes());
        ids.extend_from_slice(epoch_key.key_id().as_bytes());
        // Acceptance cutoffs count too: widening one admits retired-key ops evicted earlier.
        for (id, entry) in &self.historical_keys {
            ids.extend_from_slice(id.as_bytes());
            for cutoff in [entry.remote_cutoff_ms, entry.remote_cutoff_seq] {
                ids.push(u8::from(cutoff.is_some()));
                ids.extend_from_slice(&cutoff.unwrap_or(0).to_le_bytes());
            }
        }
        let digest = cantus_fermata::blake3_hash(&ids);
        let mut out = [0u8; 8];
        out.copy_from_slice(&digest[..8]);
        u64::from_le_bytes(out)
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
        let mut rows = self
            .store
            .list_all_record_snapshots(self.opus_id, self.octave_id)?;
        let mut rekeyed = 0usize;
        while let Some(row) = rows.pop() {
            if row.shredded || decode_snapshot_row(&row, new_epoch_key).is_ok() {
                continue;
            }
            let state = self.open_snapshot_row(&row, new_epoch_key)?;
            let updated = encode_snapshot_row(&state, new_epoch_key)?;
            let id = row.record_id;
            let expected = Revisions::from([(id, Some(row))]);
            match self.store.commit_batch(&[], &[], &[updated], &expected) {
                // Another process just wrote it, perhaps still under the old key.
                Err(CadenceError::StaleRevision) => {
                    rows.extend(self.store.get_record_snapshot(id)?);
                }
                result => {
                    result?;
                    rekeyed += 1;
                }
            }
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

    /// Open an exact stored revision for checking a staged operation.
    pub fn open_snapshot_row(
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

    /// Opens an op already held in the local store (archive export, local reads) under the
    /// active key or any historical key. No remote acceptance policy applies to local data.
    pub(crate) fn open_op_envelope(
        &self,
        env: &EncryptedOpEnvelope,
        active_key: &EpochKey,
    ) -> Result<SyncOp, CadenceError> {
        self.open_op_envelope_with(env, active_key, false)
    }

    /// Opens an op received from a relay or peer. An op that only opens under a historical key
    /// and falls outside that key's acceptance policy yields [`CadenceError::RetiredKeyWrite`].
    fn open_remote_op_envelope(
        &self,
        env: &EncryptedOpEnvelope,
        active_key: &EpochKey,
    ) -> Result<SyncOp, CadenceError> {
        self.open_op_envelope_with(env, active_key, true)
    }

    fn open_op_envelope_with(
        &self,
        env: &EncryptedOpEnvelope,
        active_key: &EpochKey,
        remote: bool,
    ) -> Result<SyncOp, CadenceError> {
        match env.open(active_key) {
            Ok(op) => Ok(op),
            Err(CadenceError::Fermata(FermataError::RecipientNotFound)) => {
                // `RecipientNotFound` means "epoch key not held" (retryable); any other failure
                // under a held key that matches the envelope slot is reported as-is so callers
                // can tell tampered ciphertext from a missing key.
                let mut held_key_failure = None;
                for entry in self.historical_keys.values() {
                    match env.open(&entry.key) {
                        Ok(op) if remote && !entry.accepts_remote(env, &op) => {
                            return Err(CadenceError::RetiredKeyWrite);
                        }
                        Ok(op) => return Ok(op),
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

    /// Returns local ops left out of the most recent [`Self::sync_with`] push because a single
    /// op exceeded what one wire frame can carry. They stay in the local store.
    pub fn last_push_errors(&self) -> &[QuarantinedOp] {
        &self.push_errors
    }

    /// Hydrates `rec` into a typed entity and records its field values as the baseline that a
    /// later save of that entity is diffed against.
    pub fn hydrate_entity<T: CantusEntity>(&self, rec: &RecordState) -> Result<T, CadenceError> {
        self.hydrate_mapped(rec, None)
    }

    /// Decode logical fields but retain physical names for dirty checking.
    pub fn hydrate_mapped<T: CantusEntity>(
        &self,
        rec: &RecordState,
        schema: Option<&crate::EntitySchema>,
    ) -> Result<T, CadenceError> {
        if let Some(schema) = schema {
            schema.check::<T>().map_err(CadenceError::Schema)?;
        }
        let entity = T::from_record(&EntityReader::mapped(rec, schema))?;
        let mut fields = rec
            .fields
            .iter()
            .map(|(name, cell)| (name.clone(), cell.value.clone()))
            .collect();
        if let Some(schema) = schema {
            schema.extend_baseline(&mut fields);
        }
        self.remember_entity_baseline(rec.record_id, fields);
        Ok(entity)
    }

    /// Returns the remembered version of `record_id` with the lowest `distance` to what the
    /// caller is saving (the newest on a tie): the version that caller most plausibly loaded.
    pub(crate) fn entity_baseline(
        &self,
        record_id: RecordId,
        distance: impl Fn(&BTreeMap<String, FieldValue>) -> usize,
    ) -> Option<BTreeMap<String, FieldValue>> {
        let baselines = self.entity_baselines.lock().ok()?;
        baselines
            .records
            .get(&record_id)?
            .1
            .iter()
            .rev()
            .min_by_key(|fields| distance(fields))
            .cloned()
    }

    /// Records `fields` as the newest loaded version of `record_id`.
    // ponytail: fixed window; a handle older than the last few loads of its record falls back
    // to the closest remembered version.
    pub(crate) fn remember_entity_baseline(
        &self,
        record_id: RecordId,
        fields: BTreeMap<String, FieldValue>,
    ) {
        const MAX_VERSIONS_PER_RECORD: usize = 8;
        if let Ok(mut guard) = self.entity_baselines.lock() {
            let baselines = &mut *guard;
            baselines.clock += 1;
            let stamp = baselines.clock;
            if let Some((previous, _)) = baselines.records.get(&record_id) {
                baselines.by_stamp.remove(previous);
            } else if baselines.records.len() >= MAX_REMEMBERED_ENTITY_RECORDS
                && let Some((_, oldest)) = baselines.by_stamp.pop_first()
            {
                baselines.records.remove(&oldest);
                if baselines.evicted.len() >= MAX_EVICTED_ENTITY_RECORDS {
                    baselines.evicted.pop_front();
                }
                baselines.evicted.push_back(oldest);
            }
            baselines.by_stamp.insert(stamp, record_id);
            let (last_remembered, versions) = baselines.records.entry(record_id).or_default();
            *last_remembered = stamp;
            versions.retain(|v| *v != fields);
            if versions.len() >= MAX_VERSIONS_PER_RECORD {
                versions.remove(0);
            }
            versions.push(fields);
        }
    }

    /// Returns `true` when `record_id` has no remembered version because its versions were
    /// forgotten for the cap, rather than because it was never loaded.
    pub(crate) fn entity_baseline_evicted(&self, record_id: RecordId) -> bool {
        self.entity_baselines.lock().is_ok_and(|baselines| {
            !baselines.records.contains_key(&record_id) && baselines.evicted.contains(&record_id)
        })
    }

    pub(crate) fn forget_entity_baselines(&self, record_ids: &[RecordId]) {
        if let Ok(mut guard) = self.entity_baselines.lock() {
            let baselines = &mut *guard;
            for id in record_ids {
                if let Some((stamp, _)) = baselines.records.remove(id) {
                    baselines.by_stamp.remove(&stamp);
                }
            }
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
                Err(err) => match classify_remote_error(&err) {
                    RemoteOpVerdict::Reject => {
                        // Can never succeed, so free its quarantine slot instead of retrying
                        // forever.
                        let _ = self.store.delete_quarantined_op(
                            self.opus_id,
                            self.octave_id,
                            item.envelope.op_id,
                        )?;
                        self.quarantined_ops
                            .retain(|q| q.op_id != item.envelope.op_id);
                        self.record_rejected_op(&item.envelope, err.to_string());
                    }
                    RemoteOpVerdict::Quarantine { evictable } => {
                        // Still not applicable under the current keyring / now_ms. Entries older
                        // than `quarantine_ttl_ms` expire, and every expiry is reported, so
                        // stale filler cannot permanently wedge sync with `QuarantineFull`.
                        let reason = err.to_string();
                        if self.quarantine_ttl_ms > 0
                            && now_ms.saturating_sub(item.quarantined_at_ms)
                                >= self.quarantine_ttl_ms
                        {
                            let _ = self.store.delete_quarantined_op(
                                self.opus_id,
                                self.octave_id,
                                item.envelope.op_id,
                            )?;
                            self.quarantined_ops
                                .retain(|q| q.op_id != item.envelope.op_id);
                            self.record_rejected_op(
                                &item.envelope,
                                format!("quarantine TTL expired: {reason}"),
                            );
                        } else if item.reason != reason || item.evictable != evictable {
                            let _ = self.store.save_quarantined_op(&QuarantinedOpEnvelope {
                                reason,
                                evictable,
                                ..item
                            })?;
                        }
                    }
                    RemoteOpVerdict::LocalFailure => {
                        // Record per-entry failure and keep going so one bad entry never blocks
                        // sync.
                        self.quarantine_retry_errors.push(QuarantinedOp {
                            op_id: item.envelope.op_id,
                            record_id: item.envelope.record_id,
                            server_seq: item.envelope.server_seq,
                            reason: err.to_string(),
                        });
                    }
                },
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
        let records = self.query_records(Some(collection), RecordFilter::Active, epoch_key)?;
        self.index.register_field(collection, field);
        Ok(self.rebuild_indexes(collection, &records))
    }

    /// Refresh local equality indexes after another connection has written to storage.
    pub fn refresh_indexes(
        &mut self,
        collection: &str,
        epoch_key: &EpochKey,
    ) -> Result<(), CadenceError> {
        if self.index.contains_collection(collection) {
            let records = self.query_records(Some(collection), RecordFilter::Active, epoch_key)?;
            self.rebuild_indexes(collection, &records);
        }
        Ok(())
    }

    fn rebuild_indexes(&mut self, collection: &str, records: &[RecordState]) -> usize {
        self.index.clear_collection(collection);
        for rec in records {
            self.index.upsert_record(rec);
        }
        records.len()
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
            out.push((self.hydrate_entity(&rec)?, hit));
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
    ///
    /// Equivalent to [`Self::import_octave_archive_at`] with the later of the system wall clock
    /// and this engine's own clock as `now_ms`; prefer that method when the caller injects time.
    pub fn import_octave_archive(
        &mut self,
        archive_bytes: &[u8],
        open_key: &ArchiveKey<'_>,
        target_epoch_key: &EpochKey,
        mode: ImportMode,
    ) -> Result<ImportSummary, CadenceError> {
        let wall_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        let now_ms = wall_ms.max(self.clock.physical_ms);
        self.import_octave_archive_at(archive_bytes, open_key, target_epoch_key, mode, now_ms)
    }

    /// Verifies, decrypts, and restores a `.cantus` [`crate::OctaveArchive`] into this engine at
    /// local time `now_ms`.
    ///
    /// The archive must have been exported from this engine's `Octave`. Its timestamps are held
    /// to the same forward clock-drift bound as remote ops (the import fails with a clock error
    /// and stores nothing if any is further ahead) and are merged into the local clock.
    pub fn import_octave_archive_at(
        &mut self,
        archive_bytes: &[u8],
        open_key: &ArchiveKey<'_>,
        target_epoch_key: &EpochKey,
        mode: ImportMode,
        now_ms: u64,
    ) -> Result<ImportSummary, CadenceError> {
        crate::service::archive::import_octave_archive(
            self,
            archive_bytes,
            open_key,
            target_epoch_key,
            mode,
            now_ms,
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
        Ok(Some(self.hydrate_entity(&rec)?))
    }

    /// Next local timestamp, always later than everything `state` holds. Only this record's
    /// edits follow a stored time that is ahead of the clock, not every later edit.
    pub(crate) fn tick_after(
        &mut self,
        state: Option<&RecordState>,
        now_ms: u64,
    ) -> Result<Hlc, CadenceError> {
        let hlc = self.clock.tick(now_ms)?;
        match state {
            Some(state) if state.updated_at >= hlc => {
                let mut next = Hlc {
                    device_id: self.device_id,
                    ..state.updated_at
                };
                Ok(next.tick(now_ms)?)
            }
            _ => Ok(hlc),
        }
    }

    /// A shred wins whatever its date. It takes the given time even when this clock or the record
    /// is ahead, because other devices hold back an op from too far in the future.
    pub(crate) const fn shred_time(&self, now_ms: u64) -> Hlc {
        Hlc::new(now_ms, self.device_id)
    }

    /// Merges timestamps that arrived outside sync (an archive) into the local clock under the
    /// remote drift bound. The latest one decides: if it is acceptable, so are the rest. On
    /// error the clock is left as it was.
    pub(crate) fn observe_imported_hlcs(
        &mut self,
        hlcs: impl IntoIterator<Item = Hlc>,
        now_ms: u64,
    ) -> Result<(), CadenceError> {
        if let Some(latest) = hlcs.into_iter().max() {
            let _ = self
                .clock
                .receive(latest, now_ms, self.max_clock_drift_ms)?;
        }
        Ok(())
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
        self.generation = self.generation.wrapping_add(1);
    }

    pub(crate) fn emit_change(&self, event: &ChangeEvent) {
        self.hooks.emit(event);
    }

    /// Sets a scalar field locally (offline-ready) using `policy` (`LastWriteWins` or `PreserveConflicts`).
    ///
    /// Returns [`CadenceError::FieldTypeMismatch`] for a scalar `value` on a field that holds
    /// collaborative text: such a write never replaces collaborative text on any replica.
    #[allow(clippy::too_many_arguments, clippy::needless_pass_by_value)]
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
        self.apply_local_edit(record_id, collection, epoch_key, now_ms, |state, _| {
            let cell = state.and_then(|rec| rec.fields.get(field));
            if cell.is_some_and(|cell| is_scalar_onto_text(&cell.value, &value)) {
                return Err(CadenceError::FieldTypeMismatch);
            }
            Ok(SyncOpKind::SetField {
                field: field.to_owned(),
                value: value.clone(),
                policy,
                resolve_conflicts: false,
                base_hlc: cell.map(|cell| cell.updated_at),
            })
        })
    }

    /// Explicitly resolves retained conflicts on a `PreserveConflicts` field to `winning_value`.
    #[allow(clippy::needless_pass_by_value)]
    pub fn resolve_field_conflict(
        &mut self,
        record_id: RecordId,
        collection: &str,
        field: &str,
        winning_value: FieldValue,
        epoch_key: &EpochKey,
        now_ms: u64,
    ) -> Result<EncryptedOpEnvelope, CadenceError> {
        self.apply_local_edit(record_id, collection, epoch_key, now_ms, |state, _| {
            Ok(SyncOpKind::SetField {
                field: field.to_owned(),
                value: winning_value.clone(),
                policy: ConflictPolicy::PreserveConflicts,
                resolve_conflicts: true,
                base_hlc: state
                    .and_then(|rec| rec.fields.get(field))
                    .map(|cell| cell.updated_at),
            })
        })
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
        self.apply_local_edit(record_id, collection, epoch_key, now_ms, |state, hlc| {
            let mut crdt = match state.and_then(|rec| rec.fields.get(field)) {
                None => TextCrdt::new(),
                Some(cell) => match &cell.value {
                    FieldValue::CollaborativeText(crdt) => crdt.clone(),
                    _ => return Err(CadenceError::FieldTypeMismatch),
                },
            };
            Ok(SyncOpKind::TextDelta {
                field: field.to_owned(),
                ops: crdt.insert_str(visible_pos, text, hlc),
            })
        })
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
        self.apply_local_edit(record_id, collection, epoch_key, now_ms, |state, _| {
            let cell = state
                .and_then(|rec| rec.fields.get(field))
                .ok_or(CadenceError::NotFound)?;
            let FieldValue::CollaborativeText(crdt) = &cell.value else {
                return Err(CadenceError::FieldTypeMismatch);
            };
            Ok(SyncOpKind::TextDelta {
                field: field.to_owned(),
                ops: crdt.clone().delete_range(visible_pos, count),
            })
        })
    }

    /// Soft-deletes `record_id` (moves to Trash while preserving field contents & concurrent offline edits).
    pub fn soft_delete(
        &mut self,
        record_id: RecordId,
        collection: &str,
        epoch_key: &EpochKey,
        now_ms: u64,
    ) -> Result<EncryptedOpEnvelope, CadenceError> {
        self.apply_local_edit(record_id, collection, epoch_key, now_ms, |_, _| {
            Ok(SyncOpKind::SoftDelete)
        })
    }

    /// Restores a previously soft-deleted record from Trash (unless permanently shredded).
    pub fn restore_from_trash(
        &mut self,
        record_id: RecordId,
        collection: &str,
        epoch_key: &EpochKey,
        now_ms: u64,
    ) -> Result<EncryptedOpEnvelope, CadenceError> {
        self.apply_local_edit(record_id, collection, epoch_key, now_ms, |_, _| {
            Ok(SyncOpKind::RestoreFromTrash)
        })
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
        self.apply_local_edit(record_id, collection, epoch_key, now_ms, |_, _| {
            Ok(SyncOpKind::ShredRecord)
        })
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
        let mut uow = self.begin_unit_of_work(epoch_key, now_ms);
        for (id, col) in targets {
            uow.shred_trashed_record(id, &col, older_than_ms);
        }
        Ok(uow.save_changes()?.affected_records)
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
    ///
    /// Use one relay account or LAN host per database. An op counts as sent once any transport
    /// accepts it, so a second one never receives it. `cursor_key` marks a place in one account's
    /// log, so another account's ops could be skipped without an error.
    pub fn sync_with<T: SyncTransport>(
        &mut self,
        transport: &T,
        cursor_key: &str,
        epoch_key: &EpochKey,
        now_ms: u64,
    ) -> Result<SyncSummary, CadenceError> {
        use crate::service::watch::SyncAttempt;
        let result = self.run_sync(transport, cursor_key, epoch_key, now_ms);
        self.last_sync = Some(match &result {
            Ok(summary) => SyncAttempt::Completed(*summary),
            Err(_) => SyncAttempt::Failed,
        });
        result
    }

    /// Local invalidation counter. Compare only within the same engine.
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// Most recent sync attempt on this engine, without transport error details.
    pub const fn last_sync(&self) -> Option<crate::service::watch::SyncAttempt> {
        self.last_sync
    }

    fn run_sync<T: SyncTransport>(
        &mut self,
        transport: &T,
        cursor_key: &str,
        epoch_key: &EpochKey,
        now_ms: u64,
    ) -> Result<SyncSummary, CadenceError> {
        // 1. Push local unsynced encrypted ops in size-bounded chunks so large offline backlogs
        //    or archive imports never exceed the 16 MiB wire frame limit.
        let pushed_ops = self.push_unsynced_ops(transport)?;
        let skipped_push_ops = self.push_errors.len();

        // 1b. Drain any queued blind-relay purges; track consecutive retry counts and surface
        //     failures in `SyncSummary` + `last_purge_errors()` without blocking remote pulls.
        let pending_purge_failures = self.drain_pending_purges(transport, now_ms)?;

        // 2. Retry any previously quarantined remote ops under the caller's current epoch key,
        //    historical keyring, and clock, then pull new remote ops past our cursor and merge
        //    deterministically. A remote op that cannot be applied is either rejected (proven
        //    junk) or durably quarantined; nothing a peer or relay sends is a hard error. Only
        //    failures of this device (storage, transport) propagate. The cursor never advances
        //    past an op that was neither applied, rejected, nor durably quarantined.
        let mut cursor = self.store.get_sync_cursor(cursor_key)?;
        // Ops nobody can open yet sit in a bounded, evictable quarantine. Their earliest relay
        // position is also kept, so any evicted one is pulled again once the keys change.
        let keyring = self.keyring_fingerprint(epoch_key);
        let mut refetch_from = self.rewind_for_new_keys(cursor_key, keyring, &mut cursor)?;
        let mut applied_remote_ops = self.retry_quarantined_ops(epoch_key, now_ms)?;
        let failed_quarantine_retries = self.quarantine_retry_errors.len();
        let mut quarantined_ops = 0usize;
        let mut pulled_ops = 0usize;
        let mut more_pending = false;

        loop {
            if pulled_ops >= MAX_PULLED_OPS_PER_SYNC {
                more_pending = true;
                break;
            }
            // A batch may be short (the relay budgets bytes), so only an empty one ends the log.
            let batch = transport.pull_ops(
                self.opus_id,
                self.octave_id,
                cursor,
                DEFAULT_PULL_BATCH_LIMIT,
            )?;
            if batch.is_empty() {
                break;
            }
            pulled_ops = pulled_ops.saturating_add(batch.len());
            let prev_cursor = cursor;
            for env in batch {
                if env.server_seq == Some(u64::MAX) {
                    // Following it would pin the cursor where no later op could ever be pulled.
                    self.record_rejected_op(&env, "relay sequence number out of range".to_owned());
                    continue;
                }
                match self.ingest_remote_op(&env, epoch_key, now_ms) {
                    Ok(true) => applied_remote_ops += 1,
                    Ok(false) => {}
                    Err(err) => match classify_remote_error(&err) {
                        RemoteOpVerdict::Reject => {
                            self.record_rejected_op(&env, err.to_string());
                        }
                        RemoteOpVerdict::Quarantine { evictable } => {
                            if let Some(seq) = env.server_seq.filter(|&seq| {
                                evictable && seq > 0 && (refetch_from == 0 || seq < refetch_from)
                            }) {
                                // Durable before the cursor can move past this op.
                                self.set_refetch_mark(cursor_key, keyring, seq)?;
                                refetch_from = seq;
                            }
                            if !self.record_quarantined_op(&env, &err, evictable, now_ms)? {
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
                        RemoteOpVerdict::LocalFailure => {
                            self.store.set_sync_cursor(
                                cursor_key,
                                self.opus_id,
                                self.octave_id,
                                cursor,
                            )?;
                            return Err(err);
                        }
                    },
                }
                if let Some(seq) = env.server_seq
                    && seq > cursor
                {
                    cursor = seq;
                }
            }
            self.store
                .set_sync_cursor(cursor_key, self.opus_id, self.octave_id, cursor)?;
            // Guard against a misbehaving relay returning batches with `server_seq <= cursor`.
            if cursor == prev_cursor {
                break;
            }
        }

        Ok(SyncSummary {
            pushed_ops,
            applied_remote_ops,
            quarantined_ops,
            rejected_ops: self.rejected_op_count,
            skipped_push_ops,
            more_pending,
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
        let op = self.open_remote_op_envelope(env, epoch_key)?;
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

        for _ in 0..MAX_COMMIT_ATTEMPTS {
            let row = self.store.get_record_snapshot(op.record_id)?;
            // Check if record is already shredded locally without needing to decrypt a shredded row.
            if row.as_ref().is_some_and(|row| row.shredded)
                && !matches!(op.kind, SyncOpKind::ShredRecord)
            {
                return Ok(false);
            }
            let state = row
                .as_ref()
                .map(|row| self.open_snapshot_row(row, epoch_key))
                .transpose()
                .map_err(|err| match err {
                    // The local snapshot is sealed under an epoch key that is not registered yet:
                    // the remote op is fine and applies once the key is added, so surface a
                    // dedicated quarantinable error instead of wedging every later sync.
                    CadenceError::Fermata(FermataError::RecipientNotFound) => {
                        CadenceError::LocalSnapshotKeyMissing
                    }
                    CadenceError::Storage(_) | CadenceError::Transport(_) => err,
                    // An unreadable or undecodable local snapshot is this device's problem; never
                    // misclassify it as a bad remote op.
                    err => CadenceError::Storage(format!(
                        "local snapshot unreadable under active epoch key or historical keyring: {err}"
                    )),
                })?;
            match self.commit_op(env, &op, row, state, epoch_key, ChangeSource::RemoteSync) {
                Err(CadenceError::StaleRevision) => {}
                result => return result.map(|()| true),
            }
        }
        Err(CadenceError::StaleRevision)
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
                // A bad chunk must never be cached, or an honest copy could not replace it.
                if chunk.chunk_hash != *hash || blake3_hash(&chunk.fermata_envelope) != *hash {
                    return Err(CadenceError::BlobIntegrityFailed);
                }
                self.store.save_blob_chunk(chunk)?;
            }
            Ok(fetched)
        })
    }

    /// Pushes every local unsynced op in size-bounded chunks and returns how many were
    /// acknowledged. Ops too large for one frame are listed in `push_errors` and left out.
    fn push_unsynced_ops<T: SyncTransport>(
        &mut self,
        transport: &T,
    ) -> Result<usize, CadenceError> {
        let mut unsynced = self.store.list_unsynced_ops(self.opus_id, self.octave_id)?;
        // An op that cannot fit a frame even alone would fail every push; leave it out (and
        // report it) so it cannot block everything queued behind it.
        self.push_errors.clear();
        let push_errors = &mut self.push_errors;
        unsynced.retain(|env| {
            let len = env.fermata_envelope.len();
            if len <= MAX_PUSHABLE_OP_BYTES {
                return true;
            }
            push_errors.push(QuarantinedOp {
                op_id: env.op_id,
                record_id: env.record_id,
                server_seq: None,
                reason: CadenceError::OpTooLarge {
                    len,
                    max: MAX_PUSHABLE_OP_BYTES,
                }
                .to_string(),
            });
            false
        });
        let mut pushed_ops = 0usize;
        let mut idx = 0usize;
        while idx < unsynced.len() {
            let start = idx;
            let mut batch_bytes = 0usize;
            while idx < unsynced.len() && (idx - start) < MAX_PUSH_BATCH_OPS {
                let op_bytes = unsynced[idx]
                    .fermata_envelope
                    .len()
                    .saturating_add(OP_ENVELOPE_OVERHEAD_BYTES);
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
        Ok(pushed_ops)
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

    fn record_rejected_op(&mut self, env: &EncryptedOpEnvelope, reason: String) {
        self.rejected_op_count += 1;
        if self.rejected_ops.len() >= MAX_QUARANTINED_OPS {
            self.rejected_ops.remove(0);
        }
        self.rejected_ops.push(QuarantinedOp {
            op_id: env.op_id,
            record_id: env.record_id,
            server_seq: env.server_seq,
            reason,
        });
    }

    /// Durably quarantines `env`; returns `Ok(false)` (recording nothing) when the per-Octave
    /// quarantine is at capacity so the caller never advances past an unstored op.
    fn record_quarantined_op(
        &mut self,
        env: &EncryptedOpEnvelope,
        err: &CadenceError,
        evictable: bool,
        now_ms: u64,
    ) -> Result<bool, CadenceError> {
        let reason = err.to_string();
        if !self.store.save_quarantined_op(&QuarantinedOpEnvelope {
            envelope: env.clone(),
            reason: reason.clone(),
            quarantined_at_ms: now_ms,
            evictable,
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

    /// Applies one local edit to the record as it is stored now.
    ///
    /// The op is dated after everything the record holds, even when an earlier run or another
    /// device had a faster clock, or the stored value would silently win. It is stored only if no
    /// other process changed the record meanwhile, else `edit` runs again on the new state.
    fn apply_local_edit(
        &mut self,
        record_id: RecordId,
        collection: &str,
        epoch_key: &EpochKey,
        now_ms: u64,
        edit: impl Fn(Option<&RecordState>, Hlc) -> Result<SyncOpKind, CadenceError>,
    ) -> Result<EncryptedOpEnvelope, CadenceError> {
        for _ in 0..MAX_COMMIT_ATTEMPTS {
            let row = self.store.get_record_snapshot(record_id)?;
            let state = row
                .as_ref()
                .map(|row| self.open_snapshot_row(row, epoch_key))
                .transpose()?;
            let mut hlc = self.tick_after(state.as_ref(), now_ms)?;
            let kind = edit(state.as_ref(), hlc);
            if matches!(kind, Ok(SyncOpKind::ShredRecord)) {
                hlc = self.shred_time(now_ms);
            }
            if state.as_ref().is_some_and(RecordState::is_shredded)
                && !matches!(kind, Ok(SyncOpKind::ShredRecord))
            {
                return Err(CadenceError::RecordShredded);
            }
            let op = SyncOp {
                opus_id: self.opus_id,
                octave_id: self.octave_id,
                record_id,
                collection: collection.to_owned(),
                hlc,
                kind: kind?,
            };
            let env = op.seal(epoch_key, PaddingProfile::Bucket256)?;
            match self.commit_op(&env, &op, row, state, epoch_key, ChangeSource::Local) {
                Err(CadenceError::StaleRevision) => {}
                result => return result.map(|()| env),
            }
        }
        Err(CadenceError::StaleRevision)
    }

    /// Merges `op` into `state`, the opened form of `row`, and stores both. Fails with
    /// [`CadenceError::StaleRevision`], storing nothing, when `row` is no longer the stored one.
    fn commit_op(
        &mut self,
        env: &EncryptedOpEnvelope,
        op: &SyncOp,
        row: Option<StoredRecordRow>,
        state: Option<RecordState>,
        epoch_key: &EpochKey,
        source: ChangeSource,
    ) -> Result<(), CadenceError> {
        let remote = source == ChangeSource::RemoteSync;
        let expected = Revisions::from([(op.record_id, row)]);
        let mut state = state.unwrap_or_else(|| {
            RecordState::new(
                self.opus_id,
                self.octave_id,
                op.record_id,
                &op.collection,
                op.hlc,
            )
        });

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
            Err(err) if remote => {
                // The remote op is valid; it just cannot be merged into this record right now.
                // A record grown past what a snapshot can hold keeps the op quarantined; any
                // other re-seal failure is a failure of this device.
                return Err(if is_payload_too_large(&err) {
                    CadenceError::RecordTooLarge {
                        len: 0,
                        max: cantus_tonic::codec::DEFAULT_MAX_FIELD_LEN,
                    }
                } else {
                    CadenceError::Storage(format!("local snapshot re-encryption failed: {err}"))
                });
            }
            Err(err) => return Err(err),
        };
        if !remote
            && matches!(
                op.kind,
                SyncOpKind::SetField { .. } | SyncOpKind::TextDelta { .. }
            )
        {
            ensure_local_snapshot_fits(&row)?;
        }
        let purges = if matches!(op.kind, SyncOpKind::ShredRecord) {
            vec![op.record_id]
        } else {
            Vec::new()
        };
        self.store.commit_batch(
            &purges,
            core::slice::from_ref(env),
            core::slice::from_ref(&row),
            &expected,
        )?;
        // `commit_batch` already deleted quarantined envelopes for shredded records atomically;
        // a second fallible store call here could report failure after a successful commit.
        self.prune_in_memory_quarantine_for_records(&purges);
        self.forget_entity_baselines(&purges);
        self.update_index_for_record(&state);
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

/// Decides what happens to a remote op whose ingestion failed with `err`.
///
/// Permanent rejection is reserved for proven junk: an envelope that fails authenticated
/// decryption under a held key, or bytes that cannot decode under any version. Anything a
/// legitimate newer, older, or offline peer could have produced is quarantined for a later
/// retry. Every variant is listed (no wildcard) so a new error forces a decision here.
const fn classify_remote_error(err: &CadenceError) -> RemoteOpVerdict {
    const RETRY: RemoteOpVerdict = RemoteOpVerdict::Quarantine { evictable: false };
    const RETRY_UNAUTHENTICATED: RemoteOpVerdict = RemoteOpVerdict::Quarantine { evictable: true };
    match err {
        CadenceError::Fermata(fermata) => match fermata {
            // A wrapped-key slot for a held epoch key failed AEAD authentication, or the
            // envelope framing/padding is malformed in a way no key or version can repair.
            FermataError::DecryptionFailed
            | FermataError::InvalidEnvelope
            | FermataError::Codec(_) => RemoteOpVerdict::Reject,
            // Not addressed to any held key, or written by a newer protocol: may open later,
            // but nothing vouches for it yet.
            FermataError::RecipientNotFound
            | FermataError::UnsupportedVersion(_)
            | FermataError::UnsupportedMode(_)
            | FermataError::UnsupportedCipherSuite(_) => RETRY_UNAUTHENTICATED,
            FermataError::RngFailed
            | FermataError::InvalidKeyMaterial
            | FermataError::NoRecipients
            | FermataError::SignatureInvalid
            | FermataError::PasswordKdfFailed
            | FermataError::InvalidRecoveryKit
            | FermataError::HandshakeFailed
            | FermataError::NonceExhausted => RETRY,
        },
        CadenceError::Tonic(tonic) => match tonic {
            // The local clock catches up (or carries) and the op then merges.
            TonicError::ClockDriftExceeded { .. } | TonicError::ClockOverflow => RETRY,
            // Authenticated plaintext of a known op version that still does not decode.
            TonicError::InvalidHex
            | TonicError::UnexpectedEof
            | TonicError::PayloadTooLarge { .. }
            | TonicError::MaxDepthExceeded { .. }
            | TonicError::UnexpectedTag { .. }
            | TonicError::InvalidUtf8
            | TonicError::InvalidBool(_)
            | TonicError::TrailingBytes(_)
            | TonicError::InvalidIdentifier(_) => RemoteOpVerdict::Reject,
        },
        // Wrong scope, op id or metadata that contradicts the authenticated payload, or a
        // structurally impossible value.
        CadenceError::InvalidOperation => RemoteOpVerdict::Reject,
        // Written under a retired key past its acceptance cutoff: no longer trusted, and a
        // removed member could otherwise fill the quarantine. If an evicted one was legitimate,
        // it is pulled again once a cutoff that admits it is registered.
        CadenceError::RetiredKeyWrite => RETRY_UNAUTHENTICATED,
        CadenceError::FieldTypeMismatch
        | CadenceError::LocalSnapshotKeyMissing
        | CadenceError::UnsupportedOpVersion
        | CadenceError::OpTooLarge { .. }
        | CadenceError::RecordTooLarge { .. }
        | CadenceError::RecordShredded
        | CadenceError::NotFound
        | CadenceError::MissingField(_)
        | CadenceError::BlobIntegrityFailed
        | CadenceError::MissingBlobChunk(_) => RETRY,
        CadenceError::Transport(_)
        | CadenceError::Storage(_)
        | CadenceError::MigrationFailed(_)
        | CadenceError::Schema(_)
        | CadenceError::UnsupportedWatchPredicate
        | CadenceError::StaleRevision
        | CadenceError::OutboxFull
        | CadenceError::QuarantineFull => RemoteOpVerdict::LocalFailure,
    }
}

/// Returns `true` when writing `value` over `stored` would be ignored because a scalar value
/// never replaces collaborative text.
pub(crate) const fn is_scalar_onto_text(stored: &FieldValue, value: &FieldValue) -> bool {
    matches!(stored, FieldValue::CollaborativeText(_))
        && !matches!(value, FieldValue::CollaborativeText(_))
}

const fn is_payload_too_large(err: &CadenceError) -> bool {
    matches!(
        err,
        CadenceError::Tonic(TonicError::PayloadTooLarge { .. })
            | CadenceError::Fermata(FermataError::Codec(TonicError::PayloadTooLarge { .. }))
    )
}

/// Refuses a local write whose record snapshot would exceed [`MAX_RECORD_SNAPSHOT_BYTES`].
pub(crate) const fn ensure_local_snapshot_fits(row: &StoredRecordRow) -> Result<(), CadenceError> {
    let len = row.fermata_snapshot.len();
    if len > MAX_RECORD_SNAPSHOT_BYTES {
        return Err(CadenceError::RecordTooLarge {
            len,
            max: MAX_RECORD_SNAPSHOT_BYTES,
        });
    }
    Ok(())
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

#[cfg(test)]
mod tests {
    use cantus_fermata::EpochKey;

    use super::*;
    use crate::adapters::memory::MemoryCadenceStore;

    struct Note {
        id: RecordId,
        body: String,
    }

    crate::cantus_entity! {
        Note, collection = "notes", id = id {
            body: String [collab],
        }
    }

    fn engine() -> CadenceEngine<MemoryCadenceStore> {
        CadenceEngine::new(
            MemoryCadenceStore::new(),
            OpusId::DEFAULT,
            OctaveId::DEFAULT,
            DeviceId::from_bytes([0x71; 16]),
            1_770_000_000_000,
        )
    }

    fn other_record(n: usize) -> RecordId {
        let mut bytes = [0xee; 16];
        let n = n.to_le_bytes();
        bytes[..n.len()].copy_from_slice(&n);
        RecordId::from_bytes(bytes)
    }

    #[test]
    fn remembered_entity_versions_are_capped_and_evict_the_least_recent_record() {
        let engine = engine();
        for n in 0..MAX_REMEMBERED_ENTITY_RECORDS {
            engine.remember_entity_baseline(other_record(n), BTreeMap::new());
        }
        // Loading the first record again makes the second one the least recently remembered.
        engine.remember_entity_baseline(other_record(0), BTreeMap::new());
        engine
            .remember_entity_baseline(other_record(MAX_REMEMBERED_ENTITY_RECORDS), BTreeMap::new());

        let remembered = engine
            .entity_baselines
            .lock()
            .map_or(0, |baselines| baselines.records.len());
        assert_eq!(remembered, MAX_REMEMBERED_ENTITY_RECORDS);
        assert!(engine.entity_baseline(other_record(0), |_| 0).is_some());
        assert!(engine.entity_baseline(other_record(1), |_| 0).is_none());
        assert!(engine.entity_baseline_evicted(other_record(1)));
        assert!(!engine.entity_baseline_evicted(other_record(2)));
    }

    #[test]
    fn save_of_an_evicted_entity_handle_keeps_text_added_since_it_was_loaded()
    -> Result<(), CadenceError> {
        let mut engine = engine();
        let key = EpochKey::generate(1)?;
        let t0 = 1_770_000_000_000;
        let id = RecordId::from_bytes([0x72; 16]);
        let created = Note {
            id,
            body: "hello".to_owned(),
        };
        let _ = engine.save_entity(&created, &key, t0 + 1)?;
        let mut stale: Note = engine.get_entity(id, &key)?.ok_or(CadenceError::NotFound)?;
        let _ = engine.insert_text(id, "notes", "body", 5, " world", &key, t0 + 2)?;

        // Loading enough other records forgets the versions `stale` was loaded with.
        for n in 0..MAX_REMEMBERED_ENTITY_RECORDS {
            engine.remember_entity_baseline(other_record(n), BTreeMap::new());
        }
        assert!(engine.entity_baseline_evicted(id));

        stale.body = "hello!".to_owned();
        let _ = engine.save_entity(&stale, &key, t0 + 3)?;
        let saved = engine.get_record(id, &key)?.ok_or(CadenceError::NotFound)?;
        let Some(FieldValue::CollaborativeText(body)) = saved.fields.get("body").map(|c| &c.value)
        else {
            return Err(CadenceError::FieldTypeMismatch);
        };
        assert_eq!(body.render_string(), "hello! world");
        Ok(())
    }
}
