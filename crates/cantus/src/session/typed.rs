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
    /// Durably queued for delivery.
    Pending,
    /// All required destinations acknowledged.
    Delivered,
}

/// Returned only after the local unit of work succeeds.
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
}

impl<'a> Session<'a> {
    /// Find an active entity in its mapped collection.
    pub fn find<T: CantusEntity>(&self, id: RecordId) -> Result<Option<T>, Error> {
        self.now()?;
        let key = &self.grant.key;
        Ok(match &self.records {
            Records::Memory(engine) => engine.borrow().collection::<T>(key).find(id)?,
            #[cfg(feature = "sqlite")]
            Records::Sqlite(engine) => engine.borrow().collection::<T>(key).find(id)?,
        })
    }

    /// Start an active-only query. Expiry is checked at execution.
    pub fn query<T: CantusEntity>(&self) -> Query<'_, 'a, T> {
        Query {
            session: self,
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
        let key = &self.grant.key;
        // Lifecycle operations must never create a placeholder or cross collections.
        match engine.get_record(id, key)? {
            Some(row)
                if row.collection == T::COLLECTION
                    && !row.is_shredded()
                    && row.is_trashed() == matches!(change, Change::Restore) => {}
            None if matches!(change, Change::Save(_)) => {}
            _ => return Err(Error::NotFound),
        }
        let transaction_id = cantus_fermata::random_array()?;
        let mut work = engine.begin_unit_of_work(key, now);
        match change {
            Change::Save(entity) => work.save(*entity),
            Change::Trash => work.soft_delete_entity::<T>(id),
            Change::Restore => work.restore_entity::<T>(id),
        };
        let summary = work.save_changes()?;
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

    /// Execute and hydrate the selected records.
    pub fn to_vec(self) -> Result<Vec<T>, Error> {
        self.session.now()?;
        match &self.session.records {
            Records::Memory(engine) => self.execute(&engine.borrow()),
            #[cfg(feature = "sqlite")]
            Records::Sqlite(engine) => self.execute(&engine.borrow()),
        }
    }

    fn execute<S: CadenceStore>(self, engine: &CadenceEngine<S>) -> Result<Vec<T>, Error> {
        let mut query = engine
            .collection::<T>(&self.session.grant.key)
            .query()
            .with_filter(self.filter);
        for (name, value) in self.predicates {
            query = query.where_eq(resolve(&name)?, value);
        }
        for name in self.sorts {
            query = query.order_by_desc(resolve(&name)?);
        }
        Ok(query.to_vec()?)
    }
}
