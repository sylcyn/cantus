use super::watch::{Access, WatchPlan};
use super::{DataAccess, resolve};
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

impl DataAccess<'_> {
    pub fn find<T: CantusEntity>(&self, id: RecordId) -> Result<Option<T>, Error> {
        let schema = self.schemas.of::<T>()?;
        read_engine!(self, engine, {
            engine
                .get_record(id, self.key)?
                .filter(|r| r.collection == T::COLLECTION && r.matches_filter(RecordFilter::Active))
                .map(|r| engine.hydrate_mapped(&r, schema))
                .transpose()
                .map_err(Error::from)
        })
    }

    pub fn save<T: CantusEntity>(&self, entity: &T) -> Result<CommitReceipt, Error> {
        self.commit(entity.record_id(), &Change::Save(entity))
    }

    pub fn soft_delete<T: CantusEntity>(&self, id: RecordId) -> Result<CommitReceipt, Error> {
        self.commit::<T>(id, &Change::Trash)
    }

    pub fn restore<T: CantusEntity>(&self, id: RecordId) -> Result<CommitReceipt, Error> {
        self.commit::<T>(id, &Change::Restore)
    }

    pub fn shred<T: CantusEntity>(&self, id: RecordId) -> Result<CommitReceipt, Error> {
        self.commit::<T>(id, &Change::Shred)
    }

    fn commit<T: CantusEntity>(
        &self,
        id: RecordId,
        change: &Change<'_, T>,
    ) -> Result<CommitReceipt, Error> {
        write_engine!(self, engine, self.apply(engine, id, change))
    }

    fn apply<T: CantusEntity, S: CadenceStore>(
        &self,
        engine: &mut CadenceEngine<S>,
        id: RecordId,
        change: &Change<'_, T>,
    ) -> Result<CommitReceipt, Error> {
        let schema = self.schemas.of::<T>()?;
        // Lifecycle operations must never create a placeholder or cross collections.
        match engine.get_record(id, self.key)? {
            Some(row)
                if row.collection == T::COLLECTION
                    && !row.is_shredded()
                    && row.is_trashed() == matches!(change, Change::Restore | Change::Shred) => {}
            None if matches!(change, Change::Save(_)) => {}
            _ => return Err(Error::NotFound),
        }
        let transaction_id = cantus_fermata::random_array()?;
        let mut work = engine.begin_unit_of_work(self.key, self.now);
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

/// The live handle a query belongs to. It checks access again when the query runs.
#[derive(Clone, Copy)]
pub(crate) enum Origin<'s, 'a> {
    #[cfg(feature = "identity")]
    Session(&'s crate::Session<'a>),
    #[cfg(feature = "governance")]
    Governed(&'s crate::GovernedSession<'a>),
    #[cfg(feature = "vault")]
    Vault(&'s crate::Vault, PhantomData<&'a ()>),
}
impl<'s> Origin<'s, '_> {
    #[cfg(feature = "vault")]
    pub const fn vault(vault: &'s crate::Vault) -> Self {
        Self::Vault(vault, PhantomData)
    }
    fn open(self) -> Result<(DataAccess<'s>, Access), Error> {
        match self {
            #[cfg(feature = "identity")]
            Self::Session(session) => Ok((session.data()?, Access::ALL)),
            #[cfg(feature = "governance")]
            Self::Governed(session) => session.data(),
            #[cfg(feature = "vault")]
            Self::Vault(vault, _) => Ok((vault.data()?, Access::ALL)),
        }
    }
}

/// A typed query scoped to one live session or vault.
#[must_use]
pub struct Query<'s, 'a, T> {
    origin: Origin<'s, 'a>,
    skip: usize,
    take: Option<usize>,
    filter: RecordFilter,
    predicates: Vec<(String, FieldValue)>,
    sorts: Vec<String>,
    entity: PhantomData<T>,
}

impl<'s, 'a, T: CantusEntity> Query<'s, 'a, T> {
    pub(crate) const fn new(origin: Origin<'s, 'a>) -> Self {
        Self {
            origin,
            skip: 0,
            take: None,
            filter: RecordFilter::Active,
            predicates: Vec::new(),
            sorts: Vec::new(),
            entity: PhantomData,
        }
    }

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

    /// Compile a key-free plan. Subscription requires an explicit limit.
    pub fn into_watch_plan(self) -> Result<WatchPlan<T>, Error> {
        let (data, _) = self.origin.open()?;
        self.compile(&data)
    }

    fn compile(self, data: &DataAccess<'_>) -> Result<WatchPlan<T>, Error> {
        let schema = data.schemas.of::<T>()?;
        read_engine!(data, engine, {
            let mut q = engine
                .query(T::COLLECTION, data.key)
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
        let origin = self.origin;
        let result = (|| {
            let (data, access) = origin.open()?;
            let plan = self.compile(&data)?;
            let schema = data.schemas.of::<T>()?;
            read_engine!(data, engine, {
                let (rows, _) = plan
                    .raw
                    .execute_mapped(engine, data.key, schema, |row| access.visible(row, schema))?;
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
            && let Origin::Governed(session) = origin
        {
            session.attempt("query.failed");
        }
        result
    }
}
