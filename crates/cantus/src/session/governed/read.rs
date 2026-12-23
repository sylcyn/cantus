use super::{CantusEntity, Error, GovernedSession, RecordId};
impl<'a> GovernedSession<'a> {
    /// Missing and hidden records have identical public results.
    pub fn find<T: CantusEntity>(&self, id: RecordId) -> Result<Option<T>, Error> {
        let result = self.policy().and_then(|policy| {
            let schema = self.inner.config.schema::<T>()?;
            with_engine!(self, e, {
                let engine = e.borrow();
                let row = engine.get_record(id, &self.inner.grant.key)?;
                row.filter(|r| {
                    r.collection == T::COLLECTION
                        && !r.is_trashed()
                        && policy.allows(self.inner.grant.user, "read", r, &[], schema)
                })
                .map(|r| engine.hydrate_mapped::<T>(&r, schema))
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
        let mut query = self.inner.query::<T>();
        query.governed = Some(self);
        query
    }
}

/// Queries share their declarative plan with personal sessions.
pub type GovernedQuery<'s, 'a, T> = crate::Query<'s, 'a, T>;
