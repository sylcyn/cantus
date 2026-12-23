//! Batched atomic `UnitOfWork` with dirty-field diffing,
//! single-transaction persistence, index maintenance, and post-commit change notifications.

use crate::outbox::{AtomicOutboxStore, Batch, Intent, Revisions};
use std::collections::BTreeMap;

use cantus_fermata::{EpochKey, PaddingProfile};
use cantus_tonic::{Hlc, RecordId};

use crate::domain::entity::{CantusEntity, EntityFieldWrite, EntityWriter, IntoFieldValue};
use crate::domain::ops::{EncryptedOpEnvelope, SyncOp, SyncOpKind};
use crate::domain::record::{ConflictPolicy, FieldValue, RecordState};
use crate::domain::text_crdt::{TextCrdt, TextOp};
use crate::error::CadenceError;
use crate::ports::store::CadenceStore;
use crate::service::engine::{
    CadenceEngine, MAX_COMMIT_ATTEMPTS, encode_snapshot_row, ensure_local_snapshot_fits,
    is_scalar_onto_text,
};
use crate::service::hooks::{ChangeEvent, ChangeKind, ChangeSource};

/// Summary returned by [`UnitOfWork::save_changes`] and [`CadenceEngine::save_entity`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SaveSummary {
    /// Number of encrypted CRDT operations emitted and committed.
    pub emitted_ops: usize,
    /// Number of distinct records written in this atomic batch.
    pub affected_records: usize,
}

enum PendingMutation {
    SaveFields {
        record_id: RecordId,
        collection: String,
        writes: Vec<EntityFieldWrite>,
        /// `true` for a whole-entity save, which is diffed against the values the entity was
        /// loaded with; an explicit single-field write always means what it says.
        from_entity: bool,
    },
    SoftDelete {
        record_id: RecordId,
        collection: String,
    },
    Restore {
        record_id: RecordId,
        collection: String,
    },
    Shred {
        record_id: RecordId,
        collection: String,
        /// Shred only a record that went to the trash by this time.
        trashed_by_ms: Option<u64>,
    },
}

/// Field values each entity saved in this batch now holds, applied to the engine's entity
/// baselines once the batch has committed.
type BaselineUpdates = BTreeMap<RecordId, BTreeMap<String, FieldValue>>;

struct StagedRecord {
    state: RecordState,
    kind: ChangeKind,
    hlc: Hlc,
    changed_fields: Vec<String>,
}

/// Atomic batched mutation builder committing multiple encrypted changes in one transaction.
///
/// Mutations queued on a `UnitOfWork` are held strictly in memory until [`Self::save_changes`]
/// is called; dropping the `UnitOfWork` uncommitted performs zero writes.
pub struct UnitOfWork<'a, S: CadenceStore> {
    engine: &'a mut CadenceEngine<S>,
    epoch_key: &'a EpochKey,
    now_ms: u64,
    pending: Vec<PendingMutation>,
    /// Records as read while staging. A commit needs them unchanged.
    loaded: Revisions,
}

impl<'a, S: CadenceStore> UnitOfWork<'a, S> {
    pub(crate) const fn new(
        engine: &'a mut CadenceEngine<S>,
        epoch_key: &'a EpochKey,
        now_ms: u64,
    ) -> Self {
        Self {
            engine,
            epoch_key,
            now_ms,
            pending: Vec::new(),
            loaded: Revisions::new(),
        }
    }

    /// Queues a strongly-typed [`CantusEntity`] save; only fields the caller changed will emit
    /// CRDT ops on [`Self::save_changes`].
    ///
    /// An entity obtained from this engine (`get_entity`, a typed query, a search) or saved
    /// through it before is diffed against the values it had at that point, so fields and
    /// collaborative text merged from other devices in the meantime are left intact. A record
    /// has one such baseline (its most recent load or save); an entity the engine has never
    /// seen is diffed against the stored snapshot.
    pub fn save<T: CantusEntity>(&mut self, entity: &T) -> &mut Self {
        let mut writer = EntityWriter::new();
        entity.write_fields(&mut writer);
        self.save_mapped(entity.record_id(), T::COLLECTION, writer)
    }

    /// Queue the output of a typed mapping captured before this unit of work.
    pub fn save_mapped(
        &mut self,
        record_id: RecordId,
        collection: &str,
        writer: EntityWriter,
    ) -> &mut Self {
        self.pending.push(PendingMutation::SaveFields {
            record_id,
            collection: collection.to_owned(),
            writes: writer.into_writes(),
            from_entity: true,
        });
        self
    }

    /// Queues an explicit scalar field mutation inside this atomic batch.
    pub fn set_field(
        &mut self,
        record_id: RecordId,
        collection: &str,
        field: &str,
        value: impl IntoFieldValue,
        policy: ConflictPolicy,
    ) -> &mut Self {
        self.pending.push(PendingMutation::SaveFields {
            record_id,
            collection: collection.to_owned(),
            writes: vec![EntityFieldWrite::Scalar {
                field: field.to_owned(),
                value: value.into_field_value(),
                policy,
            }],
            from_entity: false,
        });
        self
    }

    /// Queues a soft-delete (move to Trash) for a typed entity `T`.
    pub fn soft_delete_entity<T: CantusEntity>(&mut self, record_id: RecordId) -> &mut Self {
        self.soft_delete(record_id, T::COLLECTION)
    }

    /// Queues a soft-delete (move to Trash) for `record_id` in `collection`.
    pub fn soft_delete(&mut self, record_id: RecordId, collection: &str) -> &mut Self {
        self.pending.push(PendingMutation::SoftDelete {
            record_id,
            collection: collection.to_owned(),
        });
        self
    }

    /// Queues a restore-from-Trash for a typed entity `T`.
    pub fn restore_entity<T: CantusEntity>(&mut self, record_id: RecordId) -> &mut Self {
        self.restore_from_trash(record_id, T::COLLECTION)
    }

    /// Queues a restore-from-Trash for `record_id` in `collection`.
    pub fn restore_from_trash(&mut self, record_id: RecordId, collection: &str) -> &mut Self {
        self.pending.push(PendingMutation::Restore {
            record_id,
            collection: collection.to_owned(),
        });
        self
    }

    /// Queues a permanent hard-delete / crypto-shred for a typed entity `T`.
    pub fn shred_entity<T: CantusEntity>(&mut self, record_id: RecordId) -> &mut Self {
        self.shred_record(record_id, T::COLLECTION)
    }

    /// Queues a permanent hard-delete / crypto-shred for `record_id` in `collection`.
    pub fn shred_record(&mut self, record_id: RecordId, collection: &str) -> &mut Self {
        self.pending.push(PendingMutation::Shred {
            record_id,
            collection: collection.to_owned(),
            trashed_by_ms: None,
        });
        self
    }

    /// Like [`Self::shred_record`], but leaves the record alone unless it is still in the trash,
    /// since `older_than_ms` if given, when the batch is saved. Another process may have restored
    /// it since it was listed.
    pub fn shred_trashed_record(
        &mut self,
        record_id: RecordId,
        collection: &str,
        older_than_ms: Option<u64>,
    ) -> &mut Self {
        self.pending.push(PendingMutation::Shred {
            record_id,
            collection: collection.to_owned(),
            trashed_by_ms: Some(older_than_ms.unwrap_or(u64::MAX)),
        });
        self
    }

    /// Returns the number of queued operations awaiting [`Self::save_changes`].
    pub const fn pending_count(&self) -> usize {
        self.pending.len()
    }

    /// Diffs, encrypts, and commits all queued mutations in **one single atomic storage
    /// transaction**, updates local indexes, and fires registered `on_change` listeners.
    ///
    /// Takes `&mut self` so callers can chain in a single fluent expression
    /// (`engine.begin_unit_of_work(&key, now).save(&a).save(&b).save_changes()?`) or commit
    /// across multiple statements cleanly. If staging or storage commit fails, the queued
    /// mutations remain intact in this `UnitOfWork` so callers can inspect or retry.
    pub fn save_changes(&mut self) -> Result<SaveSummary, CadenceError> {
        if self.pending.is_empty() {
            return Ok(SaveSummary::default());
        }
        let mutations = core::mem::take(&mut self.pending);
        let mut result = Err(CadenceError::StaleRevision);
        for _ in 0..MAX_COMMIT_ATTEMPTS {
            result = self.commit_mutations(&mutations, |store, batch, _, loaded| {
                if batch.operations.is_empty() && batch.snapshots.is_empty() {
                    return Ok(());
                }
                store.commit_batch(batch.purges, batch.operations, batch.snapshots, loaded)
            });
            // Another process changed a record meanwhile: stage the edits again on top of it.
            if !matches!(result, Err(CadenceError::StaleRevision)) {
                break;
            }
        }
        if result.is_err() {
            self.pending = mutations;
        }
        result
    }

    /// Consume a prepared unit, validate its final states and atomically enqueue
    /// encrypted intents. The callback also sees successful no-ops (empty changes).
    pub fn save_atomic<E: From<CadenceError>>(
        mut self,
        expected: &Revisions,
        capacity: usize,
        validate: impl FnOnce(&[(&RecordState, &[String])]) -> Result<Vec<Intent>, E>,
    ) -> Result<SaveSummary, E>
    where
        S: AtomicOutboxStore,
    {
        let mutations = core::mem::take(&mut self.pending);
        self.commit_mutations(&mutations, |store, batch, staged, _| {
            let changes: Vec<_> = staged
                .values()
                .map(|r| (&r.state, r.changed_fields.as_slice()))
                .collect();
            let intents = validate(&changes)?;
            store.commit_with_intents(batch, expected, &intents, capacity)?;
            Ok(())
        })
    }

    fn commit_mutations<E: From<CadenceError>>(
        &mut self,
        mutations: &[PendingMutation],
        commit: impl FnOnce(
            &S,
            Batch<'_>,
            &BTreeMap<RecordId, StagedRecord>,
            &Revisions,
        ) -> Result<(), E>,
    ) -> Result<SaveSummary, E> {
        self.loaded.clear();
        let mut staged: BTreeMap<RecordId, StagedRecord> = BTreeMap::new();
        let mut envelopes: Vec<EncryptedOpEnvelope> = Vec::new();
        let mut purges: Vec<RecordId> = Vec::new();
        let mut baselines = BaselineUpdates::new();

        for mutation in mutations {
            self.apply_pending_mutation(
                mutation,
                &mut staged,
                &mut envelopes,
                &mut purges,
                &mut baselines,
            )?;
        }

        let mut snapshots = Vec::with_capacity(staged.len());
        for rec in staged.values() {
            let row = encode_snapshot_row(&rec.state, self.epoch_key)?;
            if rec.kind == ChangeKind::Upserted {
                ensure_local_snapshot_fits(&row)?;
            }
            snapshots.push(row);
        }

        commit(
            self.engine.store(),
            Batch {
                purges: &purges,
                operations: &envelopes,
                snapshots: &snapshots,
            },
            &staged,
            &self.loaded,
        )?;
        // Nothing fallible may run past this point: `commit_batch` has durably committed (and
        // already deleted quarantined envelopes for shredded records in the same transaction), so
        // an `Err` here would restore `pending` and make a retry emit duplicate ops.
        self.engine.prune_in_memory_quarantine_for_records(&purges);
        for (record_id, fields) in baselines {
            self.engine.remember_entity_baseline(record_id, fields);
        }
        self.engine.forget_entity_baselines(&purges);

        let summary = SaveSummary {
            emitted_ops: envelopes.len(),
            affected_records: staged.len(),
        };

        for (record_id, rec) in staged {
            self.engine.update_index_for_record(&rec.state);
            self.engine.emit_change(&ChangeEvent {
                record_id,
                collection: rec.state.collection,
                kind: rec.kind,
                source: ChangeSource::Local,
                hlc: rec.hlc,
                changed_fields: rec.changed_fields,
            });
        }

        Ok(summary)
    }

    fn load_staged_or_store(
        &mut self,
        staged: &BTreeMap<RecordId, StagedRecord>,
        record_id: RecordId,
    ) -> Result<Option<RecordState>, CadenceError> {
        if let Some(entry) = staged.get(&record_id) {
            return Ok(Some(entry.state.clone()));
        }
        let row = self.engine.store().get_record_snapshot(record_id)?;
        let state = row
            .as_ref()
            .map(|row| self.engine.open_snapshot_row(row, self.epoch_key))
            .transpose()?;
        self.loaded.entry(record_id).or_insert(row);
        Ok(state)
    }

    fn apply_pending_mutation(
        &mut self,
        mutation: &PendingMutation,
        staged: &mut BTreeMap<RecordId, StagedRecord>,
        envelopes: &mut Vec<EncryptedOpEnvelope>,
        purges: &mut Vec<RecordId>,
        baselines: &mut BaselineUpdates,
    ) -> Result<(), CadenceError> {
        match mutation {
            PendingMutation::SaveFields {
                record_id,
                collection,
                writes,
                from_entity,
            } => self.stage_field_writes(
                *record_id,
                collection,
                writes,
                from_entity.then_some(baselines),
                staged,
                envelopes,
            ),
            PendingMutation::SoftDelete {
                record_id,
                collection,
            } => self.stage_lifecycle(
                *record_id,
                collection,
                &SyncOpKind::SoftDelete,
                ChangeKind::SoftDeleted,
                staged,
                envelopes,
                purges,
            ),
            PendingMutation::Restore {
                record_id,
                collection,
            } => self.stage_lifecycle(
                *record_id,
                collection,
                &SyncOpKind::RestoreFromTrash,
                ChangeKind::Restored,
                staged,
                envelopes,
                purges,
            ),
            PendingMutation::Shred {
                record_id,
                collection,
                trashed_by_ms,
            } => {
                if let Some(cutoff) = trashed_by_ms {
                    let due = self
                        .load_staged_or_store(staged, *record_id)?
                        .filter(RecordState::is_trashed)
                        .and_then(|state| state.trashed_at)
                        .is_some_and(|at| at.physical_ms <= *cutoff);
                    if !due {
                        return Ok(());
                    }
                }
                self.stage_lifecycle(
                    *record_id,
                    collection,
                    &SyncOpKind::ShredRecord,
                    ChangeKind::Shredded,
                    staged,
                    envelopes,
                    purges,
                )
            }
        }
    }

    /// Returns what the entity being saved held when it was loaded (or saved earlier in this
    /// batch): of the record's remembered versions, the one closest to `writes`. The flag is set
    /// when no version is known because the record's versions were forgotten for the cap, so
    /// the entity may be an old handle. A save that is not an entity save has no baseline.
    fn entity_baseline(
        &self,
        record_id: RecordId,
        writes: &[EntityFieldWrite],
        staged_updates: Option<&BaselineUpdates>,
    ) -> (BTreeMap<String, FieldValue>, bool) {
        let Some(staged_updates) = staged_updates else {
            return (BTreeMap::new(), false);
        };
        if let Some(staged) = staged_updates.get(&record_id) {
            return (staged.clone(), false);
        }
        self.engine
            .entity_baseline(record_id, |version| {
                writes
                    .iter()
                    .map(|write| match write {
                        EntityFieldWrite::Scalar { field, value, .. } => {
                            usize::from(version.get(field) != Some(value))
                        }
                        EntityFieldWrite::CollaborativeText { field, text } => {
                            match version.get(field) {
                                Some(FieldValue::CollaborativeText(crdt)) => {
                                    text_distance(&crdt.render_string(), text)
                                }
                                _ => text.chars().count(),
                            }
                        }
                    })
                    .fold(0usize, usize::saturating_add)
            })
            .map_or_else(
                || {
                    (
                        BTreeMap::new(),
                        self.engine.entity_baseline_evicted(record_id),
                    )
                },
                |baseline| (baseline, false),
            )
    }

    fn stage_field_writes(
        &mut self,
        record_id: RecordId,
        collection: &str,
        writes: &[EntityFieldWrite],
        mut baselines: Option<&mut BaselineUpdates>,
        staged: &mut BTreeMap<RecordId, StagedRecord>,
        envelopes: &mut Vec<EncryptedOpEnvelope>,
    ) -> Result<(), CadenceError> {
        let mut state_opt = self.load_staged_or_store(staged, record_id)?;
        if state_opt.as_ref().is_some_and(RecordState::is_shredded) {
            return Err(CadenceError::RecordShredded);
        }
        let (baseline, baseline_evicted) =
            self.entity_baseline(record_id, writes, baselines.as_deref());
        if let Some(updates) = baselines.as_deref_mut() {
            // Later writes in this batch overlay the version this save started from.
            updates.entry(record_id).or_insert_with(|| baseline.clone());
        }

        let mut last_hlc: Option<Hlc> = None;
        let mut changed_fields: Vec<String> = Vec::new();

        for write in writes {
            match write {
                EntityFieldWrite::Scalar {
                    field,
                    value,
                    policy,
                } => {
                    let existing_cell = state_opt.as_ref().and_then(|s| s.fields.get(field));
                    if existing_cell.is_some_and(|cell| is_scalar_onto_text(&cell.value, value)) {
                        return Err(CadenceError::FieldTypeMismatch);
                    }
                    // A value the caller left as loaded is not a write: whatever is stored now
                    // (possibly merged from another device since) stays.
                    let caller_changed = baseline.get(field) != Some(value);
                    let value = match existing_cell {
                        // A virtual default is part of the loaded baseline only.
                        None if !caller_changed && state_opt.is_some() => continue,
                        Some(cell) if !caller_changed && cell.policy == *policy => continue,
                        Some(cell) if !caller_changed => cell.value.clone(),
                        Some(cell) if cell.value == *value && cell.policy == *policy => continue,
                        _ => value.clone(),
                    };
                    let base_hlc = existing_cell.map(|c| c.updated_at);
                    let hlc = self.engine.tick_after(state_opt.as_ref(), self.now_ms)?;
                    let state = state_opt.get_or_insert_with(|| {
                        RecordState::new(
                            self.engine.opus_id(),
                            self.engine.octave_id(),
                            record_id,
                            collection,
                            hlc,
                        )
                    });
                    let op = SyncOp {
                        opus_id: self.engine.opus_id(),
                        octave_id: self.engine.octave_id(),
                        record_id,
                        collection: collection.to_owned(),
                        hlc,
                        kind: SyncOpKind::SetField {
                            field: field.clone(),
                            value: value.clone(),
                            policy: *policy,
                            resolve_conflicts: false,
                            base_hlc,
                        },
                    };
                    envelopes.push(op.seal(self.epoch_key, PaddingProfile::Bucket256)?);
                    state.apply_set_field_causal(field, value, hlc, *policy, false, base_hlc);
                    last_hlc = Some(hlc);
                    push_unique(&mut changed_fields, field.clone());
                }
                EntityFieldWrite::CollaborativeText { field, text } => {
                    let baseline_crdt = match baseline.get(field) {
                        Some(FieldValue::CollaborativeText(crdt)) => Some(crdt),
                        _ => None,
                    };
                    if let Some((hlc, held)) = self.stage_collab_field_write(
                        record_id,
                        collection,
                        field,
                        text,
                        baseline_crdt,
                        baseline_evicted,
                        &mut state_opt,
                        envelopes,
                    )? {
                        last_hlc = Some(hlc);
                        push_unique(&mut changed_fields, field.clone());
                        if let Some(updates) = baselines.as_deref_mut() {
                            updates
                                .entry(record_id)
                                .or_default()
                                .insert(field.clone(), FieldValue::CollaborativeText(held));
                        }
                    }
                    continue;
                }
            }
            if let (Some(updates), EntityFieldWrite::Scalar { field, value, .. }) =
                (baselines.as_deref_mut(), write)
            {
                updates
                    .entry(record_id)
                    .or_default()
                    .insert(field.clone(), value.clone());
            }
        }

        if let (Some(state), Some(hlc)) = (state_opt, last_hlc) {
            merge_staged_record(staged, state, ChangeKind::Upserted, hlc, changed_fields);
        }
        Ok(())
    }

    /// Stages the text ops that turn a collaborative field into `text`. Returns the op `Hlc` and
    /// the CRDT state the caller's entity now corresponds to, or `None` when nothing changed.
    ///
    /// With a `baseline` (the text the entity was loaded with) the edit is diffed
    /// baseline -> `text` and those ops are applied on top of the stored state, so text merged
    /// from other devices since the load is kept. With `keep_stored` (an entity whose remembered
    /// versions were forgotten, so its baseline is unknown) the edit only adds text: the caller
    /// may never have seen some of the stored text, so none of it is deleted.
    #[allow(clippy::too_many_arguments)]
    fn stage_collab_field_write(
        &mut self,
        record_id: RecordId,
        collection: &str,
        field: &str,
        text: &str,
        baseline: Option<&TextCrdt>,
        keep_stored: bool,
        state_opt: &mut Option<RecordState>,
        envelopes: &mut Vec<EncryptedOpEnvelope>,
    ) -> Result<Option<(Hlc, TextCrdt)>, CadenceError> {
        let existing = state_opt
            .as_ref()
            .and_then(|s| s.fields.get(field))
            .map(|c| match &c.value {
                FieldValue::CollaborativeText(crdt) => Ok(crdt),
                _ => Err(CadenceError::FieldTypeMismatch),
            })
            .transpose()?;
        // Diff from what the caller last saw when known, else from what is stored now.
        let (mut held, insert_only) = match (baseline, existing) {
            (Some(base), Some(_)) => (base.clone(), false),
            (_, Some(current)) => (current.clone(), keep_stored),
            (_, None) => (TextCrdt::new(), false),
        };
        if held.render_string() == text {
            return Ok(None);
        }

        let hlc = self.engine.tick_after(state_opt.as_ref(), self.now_ms)?;
        // Bounded hierarchical (char -> line -> word) Myers LCS diff preserves untouched RGA
        // CharIds so distant edits (even alongside a large paste) in a single whole-entity save
        // still merge cleanly with concurrent remote edits in the unchanged regions.
        let mut text_ops = held.diff_to_ops(text, hlc);
        if insert_only {
            text_ops.retain(|op| matches!(op, TextOp::Insert { .. }));
            if text_ops.is_empty() {
                return Ok(None);
            }
        }
        let state = state_opt.get_or_insert_with(|| {
            RecordState::new(
                self.engine.opus_id(),
                self.engine.octave_id(),
                record_id,
                collection,
                hlc,
            )
        });

        let op = SyncOp {
            opus_id: self.engine.opus_id(),
            octave_id: self.engine.octave_id(),
            record_id,
            collection: collection.to_owned(),
            hlc,
            kind: SyncOpKind::TextDelta {
                field: field.to_owned(),
                ops: text_ops.clone(),
            },
        };
        envelopes.push(op.seal(self.epoch_key, PaddingProfile::Bucket256)?);
        state.apply_text_ops(field, &text_ops, hlc)?;
        Ok(Some((hlc, held)))
    }

    #[allow(clippy::too_many_arguments)]
    fn stage_lifecycle(
        &mut self,
        record_id: RecordId,
        collection: &str,
        op_kind: &SyncOpKind,
        change_kind: ChangeKind,
        staged: &mut BTreeMap<RecordId, StagedRecord>,
        envelopes: &mut Vec<EncryptedOpEnvelope>,
        purges: &mut Vec<RecordId>,
    ) -> Result<(), CadenceError> {
        let stored = self.load_staged_or_store(staged, record_id)?;
        let shred = matches!(op_kind, SyncOpKind::ShredRecord);
        if !shred && stored.as_ref().is_some_and(RecordState::is_shredded) {
            return Err(CadenceError::RecordShredded);
        }
        let hlc = if shred {
            self.engine.shred_time(self.now_ms)
        } else {
            self.engine.tick_after(stored.as_ref(), self.now_ms)?
        };
        let mut state = stored.unwrap_or_else(|| {
            RecordState::new(
                self.engine.opus_id(),
                self.engine.octave_id(),
                record_id,
                collection,
                hlc,
            )
        });

        if shred {
            envelopes.retain(|env| env.record_id != record_id);
            if !purges.contains(&record_id) {
                purges.push(record_id);
            }
        }

        let op = SyncOp {
            opus_id: self.engine.opus_id(),
            octave_id: self.engine.octave_id(),
            record_id,
            collection: collection.to_owned(),
            hlc,
            kind: op_kind.clone(),
        };
        envelopes.push(op.seal(self.epoch_key, PaddingProfile::Bucket256)?);

        match op_kind {
            SyncOpKind::SoftDelete => state.apply_soft_delete(hlc),
            SyncOpKind::RestoreFromTrash => state.apply_restore(hlc),
            SyncOpKind::ShredRecord => state.apply_shred(hlc),
            _ => {}
        }

        merge_staged_record(staged, state, change_kind, hlc, Vec::new());
        Ok(())
    }
}

fn push_unique(vec: &mut Vec<String>, val: String) {
    if !vec.contains(&val) {
        vec.push(val);
    }
}

fn merge_staged_record(
    staged: &mut BTreeMap<RecordId, StagedRecord>,
    state: RecordState,
    kind: ChangeKind,
    hlc: Hlc,
    changed_fields: Vec<String>,
) {
    let record_id = state.record_id;
    if let Some(existing) = staged.get_mut(&record_id) {
        existing.state = state;
        existing.kind = kind;
        existing.hlc = hlc;
        for f in changed_fields {
            push_unique(&mut existing.changed_fields, f);
        }
    } else {
        staged.insert(
            record_id,
            StagedRecord {
                state,
                kind,
                hlc,
                changed_fields,
            },
        );
    }
}

/// Characters outside the common prefix and suffix of `a` and `b`: a cheap stand-in for edit
/// distance when picking which loaded version an edited text came from.
fn text_distance(a: &str, b: &str) -> usize {
    let (a, b): (Vec<char>, Vec<char>) = (a.chars().collect(), b.chars().collect());
    let prefix = a.iter().zip(&b).take_while(|(x, y)| x == y).count();
    let suffix = a[prefix..]
        .iter()
        .rev()
        .zip(b[prefix..].iter().rev())
        .take_while(|(x, y)| x == y)
        .count();
    a.len() + b.len() - 2 * (prefix + suffix)
}
