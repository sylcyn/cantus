//! Batched atomic `UnitOfWork` with dirty-field diffing,
//! single-transaction persistence, index maintenance, and post-commit change notifications.

use std::collections::BTreeMap;

use cantus_core::{Hlc, RecordId};
use cantus_fermata::{EpochKey, PaddingProfile};

use crate::domain::entity::{CantusEntity, EntityFieldWrite, EntityWriter, IntoFieldValue};
use crate::domain::ops::{EncryptedOpEnvelope, SyncOp, SyncOpKind};
use crate::domain::record::{ConflictPolicy, FieldValue, RecordState};
use crate::domain::text_crdt::TextCrdt;
use crate::error::CadenceError;
use crate::ports::store::CadenceStore;
use crate::service::engine::{CadenceEngine, encode_snapshot_row};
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
    },
}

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
        }
    }

    /// Queues a strongly-typed [`CantusEntity`] save; only fields whose values differ from the
    /// stored snapshot will emit CRDT ops on [`Self::save_changes`].
    pub fn save<T: CantusEntity>(&mut self, entity: &T) -> &mut Self {
        let mut writer = EntityWriter::new();
        entity.write_fields(&mut writer);
        self.pending.push(PendingMutation::SaveFields {
            record_id: entity.record_id(),
            collection: T::COLLECTION.to_owned(),
            writes: writer.into_writes(),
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
        let result = self.commit_mutations(&mutations);
        if result.is_err() {
            self.pending = mutations;
        }
        result
    }

    fn commit_mutations(
        &mut self,
        mutations: &[PendingMutation],
    ) -> Result<SaveSummary, CadenceError> {
        let mut staged: BTreeMap<RecordId, StagedRecord> = BTreeMap::new();
        let mut envelopes: Vec<EncryptedOpEnvelope> = Vec::new();
        let mut purges: Vec<RecordId> = Vec::new();

        for mutation in mutations {
            self.apply_pending_mutation(mutation, &mut staged, &mut envelopes, &mut purges)?;
        }

        if envelopes.is_empty() && staged.is_empty() {
            return Ok(SaveSummary::default());
        }

        let mut snapshots = Vec::with_capacity(staged.len());
        for rec in staged.values() {
            snapshots.push(encode_snapshot_row(&rec.state, self.epoch_key)?);
        }

        self.engine
            .store()
            .commit_batch(&purges, &envelopes, &snapshots)?;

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
        &self,
        staged: &BTreeMap<RecordId, StagedRecord>,
        record_id: RecordId,
    ) -> Result<Option<RecordState>, CadenceError> {
        if let Some(entry) = staged.get(&record_id) {
            return Ok(Some(entry.state.clone()));
        }
        self.engine.get_record(record_id, self.epoch_key)
    }

    fn apply_pending_mutation(
        &mut self,
        mutation: &PendingMutation,
        staged: &mut BTreeMap<RecordId, StagedRecord>,
        envelopes: &mut Vec<EncryptedOpEnvelope>,
        purges: &mut Vec<RecordId>,
    ) -> Result<(), CadenceError> {
        match mutation {
            PendingMutation::SaveFields {
                record_id,
                collection,
                writes,
            } => self.stage_field_writes(*record_id, collection, writes, staged, envelopes),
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
            } => self.stage_lifecycle(
                *record_id,
                collection,
                &SyncOpKind::ShredRecord,
                ChangeKind::Shredded,
                staged,
                envelopes,
                purges,
            ),
        }
    }

    fn stage_field_writes(
        &mut self,
        record_id: RecordId,
        collection: &str,
        writes: &[EntityFieldWrite],
        staged: &mut BTreeMap<RecordId, StagedRecord>,
        envelopes: &mut Vec<EncryptedOpEnvelope>,
    ) -> Result<(), CadenceError> {
        let existing_opt = self.load_staged_or_store(staged, record_id)?;
        if existing_opt.as_ref().is_some_and(RecordState::is_shredded) {
            return Err(CadenceError::RecordShredded);
        }

        let mut state_opt = existing_opt;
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
                    let unchanged = existing_cell
                        .is_some_and(|cell| cell.value == *value && cell.policy == *policy);
                    if unchanged {
                        continue;
                    }
                    let base_hlc = existing_cell.map(|c| c.updated_at);
                    let hlc = self.engine.tick_clock(self.now_ms)?;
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
                    state.apply_set_field_causal(
                        field,
                        value.clone(),
                        hlc,
                        *policy,
                        false,
                        base_hlc,
                    );
                    last_hlc = Some(hlc);
                    push_unique(&mut changed_fields, field.clone());
                }
                EntityFieldWrite::CollaborativeText { field, text } => {
                    if let Some(hlc) = self.stage_collab_field_write(
                        record_id,
                        collection,
                        field,
                        text,
                        &mut state_opt,
                        envelopes,
                    )? {
                        last_hlc = Some(hlc);
                        push_unique(&mut changed_fields, field.clone());
                    }
                }
            }
        }

        if let (Some(state), Some(hlc)) = (state_opt, last_hlc) {
            merge_staged_record(staged, state, ChangeKind::Upserted, hlc, changed_fields);
        }
        Ok(())
    }

    fn stage_collab_field_write(
        &mut self,
        record_id: RecordId,
        collection: &str,
        field: &str,
        text: &str,
        state_opt: &mut Option<RecordState>,
        envelopes: &mut Vec<EncryptedOpEnvelope>,
    ) -> Result<Option<Hlc>, CadenceError> {
        let existing_text = state_opt
            .as_ref()
            .and_then(|s| s.fields.get(field))
            .map(|c| match &c.value {
                FieldValue::CollaborativeText(crdt) => Ok(crdt.render_string()),
                _ => Err(CadenceError::FieldTypeMismatch),
            })
            .transpose()?;

        if existing_text.as_deref() == Some(text) || (existing_text.is_none() && text.is_empty()) {
            return Ok(None);
        }

        let hlc = self.engine.tick_clock(self.now_ms)?;
        let state = state_opt.get_or_insert_with(|| {
            RecordState::new(
                self.engine.opus_id(),
                self.engine.octave_id(),
                record_id,
                collection,
                hlc,
            )
        });

        let mut crdt = match state.fields.get(field) {
            Some(cell) => match &cell.value {
                FieldValue::CollaborativeText(c) => c.clone(),
                _ => return Err(CadenceError::FieldTypeMismatch),
            },
            None => TextCrdt::new(),
        };
        // Minimal common-prefix / common-suffix diff so untouched characters keep their original
        // RGA CharIds and concurrent multi-device edits merge cleanly without duplicating text.
        let old_chars: Vec<char> = crdt.render_string().chars().collect();
        let new_chars: Vec<char> = text.chars().collect();
        let mut prefix = 0usize;
        while prefix < old_chars.len()
            && prefix < new_chars.len()
            && old_chars[prefix] == new_chars[prefix]
        {
            prefix += 1;
        }
        let mut suffix = 0usize;
        while suffix < (old_chars.len() - prefix)
            && suffix < (new_chars.len() - prefix)
            && old_chars[old_chars.len() - 1 - suffix] == new_chars[new_chars.len() - 1 - suffix]
        {
            suffix += 1;
        }
        let delete_count = old_chars.len() - prefix - suffix;
        let inserted: String = new_chars[prefix..new_chars.len() - suffix].iter().collect();

        let mut text_ops = Vec::new();
        if delete_count > 0 {
            text_ops.extend(crdt.delete_range(prefix, delete_count));
        }
        if !inserted.is_empty() {
            text_ops.extend(crdt.insert_str(prefix, &inserted, hlc));
        }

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
        Ok(Some(hlc))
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
        let hlc = self.engine.tick_clock(self.now_ms)?;
        let mut state = self
            .load_staged_or_store(staged, record_id)?
            .unwrap_or_else(|| {
                RecordState::new(
                    self.engine.opus_id(),
                    self.engine.octave_id(),
                    record_id,
                    collection,
                    hlc,
                )
            });

        if matches!(op_kind, SyncOpKind::ShredRecord) {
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
