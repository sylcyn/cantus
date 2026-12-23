use super::watch::{Access, WatchPlan};
use super::{Records, Session, resolve};
use crate::{CantusEntity, Error, FieldValue, IntoFieldValue, RecordId};
use cantus_cadence::{CadenceEngine, CadenceStore, RecordFilter};
use std::marker::PhantomData;

/// Personal sessions have no audit sink.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum AuditStatus {
    /// No audit delivery requested.
    Disabled,
    /// Queued with the business write. Only persistent storage survives process exit.
    Pending,
    /// No records changed and no audit delivery was requested.
    NoChange,
}

/// Snapshot at local commit. Later delivery does not mutate this receipt.
/// Use the dispatcher report for acknowledgements and deduplicate by event ID.
#[derive(Debug, PartialEq, Eq)]
pub struct CommitReceipt {
    /// Correlation ID for this operation, including successful no-ops.
    pub transaction_id: [u8; 16],
    /// Records actually written. Empty for an unchanged entity.
    pub affected_ids: Vec<RecordId>,
    /// Delivery state for the local commit.
    pub audit: AuditStatus,
}

enum Change<'a, T> {
    Save(&'a T),
    Trash,
    Restore,
    Shred,
}

impl<'a> Session<'a> {
    /// Find an active entity in its mapped collection.
    pub fn find<T: CantusEntity>(&self, id: RecordId) -> Result<Option<T>, Error> {
        self.now()?;
        let key = &self.grant.key;
        let schema = self.config.schema::<T>()?;
        read_engine!(self, engine, {
            engine
                .get_record(id, key)?
                .filter(|r| r.collection == T::COLLECTION && r.matches_filter(RecordFilter::Active))
                .map(|r| engine.hydrate_mapped(&r, schema))
                .transpose()
                .map_err(Error::from)
        })
    }

    /// Start an active-only query. Expiry is checked at execution.
    pub fn query<T: CantusEntity>(&self) -> Query<'_, 'a, T> {
        Query {
            session: self,
            #[cfg(feature = "governance")]
            governed: None,
            skip: 0,
            take: None,
            filter: RecordFilter::Active,
            predicates: Vec::new(),
            sorts: Vec::new(),
            entity: PhantomData,
        }
    }

    /// Insert or diff an active entity against its latest load or save in this engine.
    /// Keep one editable copy per ID. Load existing records before editing.
    pub fn save<T: CantusEntity>(&mut self, entity: &T) -> Result<CommitReceipt, Error> {
        self.commit(entity.record_id(), &Change::Save(entity))
    }

    /// Move an active entity to the trash.
    pub fn soft_delete<T: CantusEntity>(&mut self, id: RecordId) -> Result<CommitReceipt, Error> {
        self.commit::<T>(id, &Change::Trash)
    }

    /// Return a trashed entity to the active collection.
    pub fn restore<T: CantusEntity>(&mut self, id: RecordId) -> Result<CommitReceipt, Error> {
        self.commit::<T>(id, &Change::Restore)
    }

    /// Permanently delete a trashed entity. This cannot be undone.
    ///
    /// Active entities return [`Error::NotFound`], so trash first. Late edits from other
    /// devices are dropped and the next sync asks the relay to purge its copies. Archives
    /// made earlier keep theirs.
    pub fn shred<T: CantusEntity>(&mut self, id: RecordId) -> Result<CommitReceipt, Error> {
        self.commit::<T>(id, &Change::Shred)
    }

    fn commit<T: CantusEntity>(
        &self,
        id: RecordId,
        change: &Change<'_, T>,
    ) -> Result<CommitReceipt, Error> {
        let now = self.now()?;
        match &self.records {
            Records::Memory(engine) => self.apply(&mut engine.borrow_mut(), now, id, change),
            #[cfg(feature = "sqlite")]
            Records::Sqlite(engine) => self.apply(&mut engine.borrow_mut(), now, id, change),
        }
    }

    fn apply<T: CantusEntity, S: CadenceStore>(
        &self,
        engine: &mut CadenceEngine<S>,
        now: u64,
        id: RecordId,
        change: &Change<'_, T>,
    ) -> Result<CommitReceipt, Error> {
        let schema = self.config.schema::<T>()?;
        let key = &self.grant.key;
        // Lifecycle operations must never create a placeholder or cross collections.
        match engine.get_record(id, key)? {
            Some(row)
                if row.collection == T::COLLECTION
                    && !row.is_shredded()
                    && row.is_trashed() == matches!(change, Change::Restore | Change::Shred) => {}
            None if matches!(change, Change::Save(_)) => {}
            _ => return Err(Error::NotFound),
        }
        let transaction_id = cantus_fermata::random_array()?;
        let mut work = engine.begin_unit_of_work(key, now);
        match change {
            Change::Save(entity) => {
                let mut writer = cantus_cadence::EntityWriter::new();
                entity.write_fields(&mut writer);
                if let Some(schema) = schema {
                    writer.map_fields(schema)?;
                }
                work.save_mapped(id, T::COLLECTION, writer)
            }
            Change::Trash => work.soft_delete_entity::<T>(id),
            Change::Restore => work.restore_entity::<T>(id),
            Change::Shred => work.shred_trashed_record(id, T::COLLECTION, None),
        };
        let summary = work.save_changes()?;
        if summary.affected_records == 0 && matches!(change, Change::Shred) {
            // Another process restored it meanwhile.
            return Err(Error::NotFound);
        }
        Ok(CommitReceipt {
            transaction_id,
            affected_ids: if summary.affected_records == 0 {
                vec![]
            } else {
                vec![id]
            },
            audit: AuditStatus::Disabled,
        })
    }
}

/// A typed query scoped to one live session.
#[must_use]
pub struct Query<'s, 'a, T> {
    session: &'s Session<'a>,
    #[cfg(feature = "governance")]
    pub(super) governed: Option<&'s super::governed::GovernedSession<'a>>,
    skip: usize,
    take: Option<usize>,
    filter: RecordFilter,
    predicates: Vec<(String, FieldValue)>,
    sorts: Vec<String>,
    entity: PhantomData<T>,
}

impl<T: CantusEntity> Query<'_, '_, T> {
    /// Require equality on a stored field. All conditions must match.
    pub fn where_eq(mut self, field: &str, value: impl IntoFieldValue) -> Self {
        self.predicates
            .push((field.to_owned(), value.into_field_value()));
        self
    }

    /// Sort descending, breaking ties by record ID.
    pub fn order_by_desc(mut self, field: &str) -> Self {
        self.sorts.push(field.to_owned());
        self
    }

    /// Select trashed records instead of active records.
    pub fn only_trashed(mut self) -> Self {
        self.filter = RecordFilter::Trashed;
        self
    }

    /// Skip this many authorised matches.
    pub const fn skip(mut self, n: usize) -> Self {
        self.skip = n;
        self
    }
    /// Bound the visible window.
    pub const fn take(mut self, n: usize) -> Self {
        self.take = Some(n);
        self
    }

    fn access(&self) -> Result<Access, Error> {
        #[cfg(feature = "governance")]
        if let Some(g) = self.governed {
            return Access::governed(g);
        }
        Access::personal(self.session)
    }
    /// Compile a key-free plan. Subscription requires an explicit limit.
    pub fn into_watch_plan(self) -> Result<WatchPlan<T>, Error> {
        self.access()?;
        self.compile()
    }

    fn compile(self) -> Result<WatchPlan<T>, Error> {
        let schema = self.session.config.schema::<T>()?;
        read_engine!(self.session, engine, {
            let mut q = engine
                .query(T::COLLECTION, &self.session.grant.key)
                .with_filter(self.filter)
                .skip(self.skip);
            if let Some(take) = self.take {
                q = q.take(take);
            }
            for (field, value) in self.predicates {
                q = q.where_eq(resolve(&field)?, value);
            }
            for field in self.sorts {
                q = q.order_by_desc(resolve(&field)?);
            }
            let plan = q.into_watch_plan()?;
            if let Some(schema) = schema {
                plan.validate_schema(schema)?;
            }
            Ok(WatchPlan::new(plan))
        })
    }
    /// Count authorised matches before pagination.
    pub fn count(mut self) -> Result<usize, Error> {
        self.skip = 0;
        self.take = None;
        self.run(false).map(|(n, _)| n)
    }
    /// Read a zero-based window of visible rows.
    pub fn page(self, offset: usize, limit: usize) -> Result<Vec<T>, Error> {
        self.skip(offset).take(limit).to_vec()
    }
    /// Execute and hydrate the selected records.
    pub fn to_vec(self) -> Result<Vec<T>, Error> {
        self.run(true).map(|(_, rows)| rows)
    }
    fn run(self, hydrate: bool) -> Result<(usize, Vec<T>), Error> {
        let session = self.session;
        #[cfg(feature = "governance")]
        let governed = self.governed;
        let result = (|| {
            let access = self.access()?;
            let plan = self.compile()?;
            let schema = session.config.schema::<T>()?;
            read_engine!(session, engine, {
                let (rows, _) =
                    plan.raw
                        .execute_mapped(engine, &session.grant.key, schema, |row| {
                            access.visible(row, schema)
                        })?;
                let count = rows.len();
                let items = if hydrate {
                    rows.iter()
                        .map(|row| engine.hydrate_mapped(row, schema))
                        .collect::<Result<_, _>>()?
                } else {
                    vec![]
                };
                Ok((count, items))
            })
        })();
        #[cfg(feature = "governance")]
        if result.is_err()
            && let Some(g) = governed
        {
            g.attempt("query.failed");
        }
        result
    }
}
