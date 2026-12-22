use super::{CadenceEngine, CantusEntity, Error, GovernedSession, Policy, RecordId, resolve};
use crate::{FieldValue, IntoFieldValue};
use cantus_cadence::{CadenceStore, RecordState};
use std::marker::PhantomData;

impl<'a> GovernedSession<'a> {
    /// Missing and hidden records have identical public results.
    pub fn find<T: CantusEntity>(&self, id: RecordId) -> Result<Option<T>, Error> {
        let result = self.policy().and_then(|policy| {
            with_engine!(self, e, {
                let engine = e.borrow();
                let row = engine.get_record(id, &self.inner.grant.key)?;
                row.filter(|r| {
                    r.collection == T::COLLECTION
                        && !r.is_trashed()
                        && policy.allows(self.inner.grant.user, "read", r, &[])
                })
                .map(|r| engine.hydrate_entity::<T>(&r))
                .transpose()
                .map_err(Error::from)
            })
        });
        if !matches!(result, Ok(Some(_))) {
            self.attempt("lookup.unavailable");
        }
        result
    }

    /// A fresh read plan. Permissions are evaluated when executed.
    pub fn query<T: CantusEntity>(&self) -> GovernedQuery<'_, 'a, T> {
        GovernedQuery {
            session: self,
            predicates: vec![],
            sorts: vec![],
            trash: false,
            entity: PhantomData,
        }
    }
}

/// Read filters apply to authorised rows before pagination or hydration.
#[must_use]
pub struct GovernedQuery<'s, 'a, T> {
    session: &'s GovernedSession<'a>,
    predicates: Vec<(String, FieldValue)>,
    sorts: Vec<String>,
    trash: bool,
    entity: PhantomData<T>,
}

impl<T: CantusEntity> GovernedQuery<'_, '_, T> {
    /// Require a matching field.
    pub fn where_eq(mut self, name: &str, value: impl IntoFieldValue) -> Self {
        self.predicates
            .push((name.into(), value.into_field_value()));
        self
    }
    /// Highest value first.
    pub fn order_by_desc(mut self, name: &str) -> Self {
        self.sorts.push(name.into());
        self
    }
    /// Read trash instead of the active set.
    pub fn only_trashed(mut self) -> Self {
        self.trash = true;
        self
    }
    /// Count only visible rows.
    pub fn count(self) -> Result<usize, Error> {
        self.run(None).map(|(count, _)| count)
    }
    /// Load all visible rows.
    pub fn to_vec(self) -> Result<Vec<T>, Error> {
        self.page(0, usize::MAX)
    }
    /// Skip `offset` visible records and load up to `limit`.
    pub fn page(self, offset: usize, limit: usize) -> Result<Vec<T>, Error> {
        self.run(Some((offset, limit))).map(|(_, rows)| rows)
    }

    fn run(self, page: Option<(usize, usize)>) -> Result<(usize, Vec<T>), Error> {
        let session = self.session;
        let result = session
            .policy()
            .and_then(|policy| with_engine!(session, e, self.execute(&e.borrow(), &policy, page)));
        if result.is_err() {
            session.attempt("query.failed");
        }
        result
    }

    fn execute<S: CadenceStore>(
        self,
        engine: &CadenceEngine<S>,
        policy: &Policy,
        page: Option<(usize, usize)>,
    ) -> Result<(usize, Vec<T>), Error> {
        let mut query = engine.query(T::COLLECTION, &self.session.inner.grant.key);
        if self.trash {
            query = query.only_trashed();
        }
        for (field, value) in self.predicates {
            query = query.where_eq(resolve(&field)?, value);
        }
        for name in self.sorts {
            query = query.order_by_desc(resolve(&name)?);
        }
        let visible = query
            .to_vec()?
            .into_iter()
            .filter(|r: &RecordState| policy.allows(self.session.inner.grant.user, "read", r, &[]));
        match page {
            None => Ok((visible.count(), vec![])),
            Some((offset, limit)) => {
                let rows = visible
                    .skip(offset)
                    .take(limit)
                    .map(|r| engine.hydrate_entity::<T>(&r))
                    .collect::<Result<Vec<_>, _>>()?;
                Ok((rows.len(), rows))
            }
        }
    }
}
