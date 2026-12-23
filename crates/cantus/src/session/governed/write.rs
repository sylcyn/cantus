use super::{
    AtomicOutboxStore, AuditStatus, CadenceEngine, CantusEntity, CommitReceipt, Error,
    GovernedSession, Policy, RecordId,
};
use cantus_cadence::{CadenceStore, EntityWriter, RecordState, StoredRecordRow, outbox::Revisions};
use std::collections::BTreeMap;

enum Operation {
    Save(EntityWriter),
    Trash,
    Restore,
}
struct Mutation {
    collection: &'static str,
    old: Option<RecordState>,
    operation: Operation,
}

type Snapshot = Option<(StoredRecordRow, RecordState)>;

/// One mutation per record. A staging error invalidates the whole transaction.
pub struct Transaction<'a> {
    config: &'a crate::Config,
    load: &'a dyn Fn(RecordId) -> Result<Snapshot, Error>,
    revisions: Revisions,
    changes: BTreeMap<RecordId, Mutation>,
    failed: bool,
}

impl Transaction<'_> {
    /// Stage a create or update, deriving the action from stored state.
    pub fn save<T: CantusEntity>(&mut self, entity: &T) -> Result<(), Error> {
        let mut writer = EntityWriter::new();
        entity.write_fields(&mut writer);
        self.stage::<T>(entity.record_id(), Operation::Save(writer))
    }
    /// Stage a move to trash.
    pub fn soft_delete<T: CantusEntity>(&mut self, id: RecordId) -> Result<(), Error> {
        self.stage::<T>(id, Operation::Trash)
    }
    /// Stage a restore.
    pub fn restore<T: CantusEntity>(&mut self, id: RecordId) -> Result<(), Error> {
        self.stage::<T>(id, Operation::Restore)
    }

    fn stage<T: CantusEntity>(
        &mut self,
        id: RecordId,
        mut operation: Operation,
    ) -> Result<(), Error> {
        if self.failed || self.changes.contains_key(&id) || self.changes.len() >= 64 {
            self.failed = true;
            return Err(Error::UnsupportedOperation);
        }
        self.failed = true;
        if let Some(schema) = self.config.schemas.of::<T>()?
            && let Operation::Save(writer) = &mut operation
        {
            writer.map_fields(schema)?;
        }
        let (revision, old) = (self.load)(id)?.unzip();
        match &old {
            Some(row)
                if row.collection == T::COLLECTION
                    && !row.is_shredded()
                    && row.is_trashed() == matches!(operation, Operation::Restore) => {}
            None if matches!(operation, Operation::Save(_)) => {}
            _ => return Err(Error::NotFound),
        }
        self.revisions.insert(id, revision);
        self.changes.insert(
            id,
            Mutation {
                collection: T::COLLECTION,
                old,
                operation,
            },
        );
        self.failed = false;
        Ok(())
    }
}

impl GovernedSession<'_> {
    /// Save a single entity through the same atomic path as a mixed batch.
    pub fn save<T: CantusEntity>(&mut self, entity: &T) -> Result<CommitReceipt, Error> {
        self.transaction(|tx| tx.save(entity))
    }
    /// Move one authorised entity to trash.
    pub fn soft_delete<T: CantusEntity>(&mut self, id: RecordId) -> Result<CommitReceipt, Error> {
        self.transaction(|tx| tx.soft_delete::<T>(id))
    }
    /// Restore one authorised entity.
    pub fn restore<T: CantusEntity>(&mut self, id: RecordId) -> Result<CommitReceipt, Error> {
        self.transaction(|tx| tx.restore::<T>(id))
    }

    /// Prepare at most 64 distinct records. Reject every mutation on any
    /// denial, stale revision, expired grant or insufficient delivery capacity.
    pub fn transaction(
        &mut self,
        build: impl FnOnce(&mut Transaction<'_>) -> Result<(), Error>,
    ) -> Result<CommitReceipt, Error> {
        let result = self.prepare(build);
        match &result {
            Err(Error::Denied) => self.attempt("transaction.denied"),
            Err(_) => self.attempt("transaction.failed"),
            Ok(_) => {}
        }
        result
    }

    fn prepare(
        &self,
        build: impl FnOnce(&mut Transaction<'_>) -> Result<(), Error>,
    ) -> Result<CommitReceipt, Error> {
        let policy = self.policy()?;
        let load = |id| {
            with_engine!(self, e, {
                let engine = e.borrow();
                engine
                    .store()
                    .get_record_snapshot(id)?
                    .map(|row| {
                        let state = engine.open_snapshot_row(&row, &self.inner.grant.key)?;
                        if state.opus_id != policy.opus
                            || state.octave_id != policy.octave
                            || state.record_id != id
                        {
                            return Err(Error::Denied);
                        }
                        Ok((row, state))
                    })
                    .transpose()
            })
        };
        let mut tx = Transaction {
            config: self.inner.config,
            load: &load,
            revisions: Revisions::new(),
            changes: BTreeMap::new(),
            failed: false,
        };
        build(&mut tx)?;
        if tx.failed || tx.changes.is_empty() {
            return Err(Error::UnsupportedOperation);
        }
        with_engine!(self, e, self.commit(&mut e.borrow_mut(), tx, &policy))
    }

    fn commit<S: AtomicOutboxStore>(
        &self,
        engine: &mut CadenceEngine<S>,
        tx: Transaction<'_>,
        policy: &Policy,
    ) -> Result<CommitReceipt, Error> {
        let now = self.inner.now()?;
        let mut work = engine.begin_unit_of_work(&self.inner.grant.key, now);
        let mut checks = Vec::new();
        for (id, mutation) in tx.changes {
            let action = match mutation.operation {
                Operation::Save(writer) => {
                    work.save_mapped(id, mutation.collection, writer);
                    if mutation.old.is_some() {
                        "update"
                    } else {
                        "create"
                    }
                }
                Operation::Trash => {
                    work.soft_delete(id, mutation.collection);
                    "trash"
                }
                Operation::Restore => {
                    work.restore_from_trash(id, mutation.collection);
                    "restore"
                }
            };
            checks.push((
                id,
                mutation.old,
                action,
                self.inner.config.schemas.get(mutation.collection),
            ));
        }
        let transaction_id = cantus_fermata::random_array()?;
        let mut affected = vec![];
        work.save_atomic::<Error>(&tx.revisions, self.rules.capacity, |states| {
            let user = self.inner.grant.user;
            for (id, old, action, schema) in checks {
                let change = states.iter().find(|(row, _)| row.record_id == id);
                let fields = change.map_or(&[][..], |(_, names)| *names);
                if let Some(previous) = old
                    && !policy.allows(user, action, &previous, fields, schema)
                {
                    return Err(Error::Denied);
                }
                if let Some((row, _)) = change {
                    if !policy.allows(user, action, row, fields, schema) {
                        return Err(Error::Denied);
                    }
                    affected.push((id, action));
                }
            }
            let intents = self.intents(transaction_id, policy.revision, &affected, now)?;
            if self.policy()?.revision != policy.revision {
                return Err(Error::StaleRevision);
            }
            Ok(intents)
        })?;
        Ok(CommitReceipt {
            transaction_id,
            audit: if affected.is_empty() {
                AuditStatus::NoChange
            } else {
                AuditStatus::Pending
            },
            affected_ids: affected.into_iter().map(|(id, _)| id).collect(),
        })
    }
}
