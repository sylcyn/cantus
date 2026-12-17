//! Fluent LINQ-like local query builders (`RecordQuery`, `TypedQuery`), EF-style `DbSet<T>`
//! facades (`TypedCollection`, `TypedCollectionMut`), and device-local $O(1)$ equality indexes
//! (`LocalFieldIndex`).

use core::cmp::Ordering;
use core::marker::PhantomData;
use std::collections::{BTreeMap, BTreeSet};

use cantus_core::{RecordFilter, RecordId};
use cantus_fermata::EpochKey;

use crate::domain::entity::{CantusEntity, EntityReader, IntoFieldValue};
use crate::domain::record::{FieldValue, RecordState};
use crate::error::CadenceError;
use crate::ports::store::CadenceStore;
use crate::service::engine::CadenceEngine;
use crate::service::search::{SearchHit, SearchMode};
use crate::service::unit_of_work::SaveSummary;

/// Sort ordering for fluent query clauses (`order_by_asc` / `order_by_desc`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SortDirection {
    /// Ascending order (`A -> Z`, `0 -> 9`, `false -> true`, `Null` first).
    Asc,
    /// Descending order (`Z -> A`, `9 -> 0`, `true -> false`).
    Desc,
}

/// Ordered canonical key used inside [`LocalFieldIndex`] and multi-key sorting.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum ComparableValue {
    Null,
    Bool(bool),
    Int64(i64),
    Text(String),
    Bytes(Vec<u8>),
}

impl ComparableValue {
    fn from_field(val: &FieldValue) -> Self {
        match val {
            FieldValue::Null => Self::Null,
            FieldValue::Bool(b) => Self::Bool(*b),
            FieldValue::Int64(n) => Self::Int64(*n),
            FieldValue::Text(s) => Self::Text(s.clone()),
            FieldValue::Bytes(b) => Self::Bytes(b.clone()),
            FieldValue::CollaborativeText(crdt) => Self::Text(crdt.render_string()),
        }
    }
}

/// Device-local, in-memory derived equality index for $O(1)$ lookups without scanning/decrypting
/// an entire collection on every query.
///
/// Strictly client-side (never replicated or transmitted to blind relays).
#[derive(Debug, Default)]
pub(crate) struct LocalFieldIndex {
    /// `(collection, field_name)` -> `ComparableValue` -> matching active `RecordId`s.
    indexes: BTreeMap<(String, String), BTreeMap<ComparableValue, BTreeSet<RecordId>>>,
    /// Reverse lookup (`record_id` -> `(collection, indexed entries)`) for O(k) updates/removals.
    reverse: BTreeMap<RecordId, Vec<(String, String, ComparableValue)>>,
}

impl LocalFieldIndex {
    pub(crate) fn register_field(&mut self, collection: &str, field: &str) {
        self.indexes
            .entry((collection.to_owned(), field.to_owned()))
            .or_default();
    }

    pub(crate) fn remove_record(&mut self, record_id: RecordId) {
        let Some(entries) = self.reverse.remove(&record_id) else {
            return;
        };
        for (col, fld, key) in entries {
            if let Some(val_map) = self.indexes.get_mut(&(col, fld)) {
                let empty = val_map.get_mut(&key).is_some_and(|set| {
                    set.remove(&record_id);
                    set.is_empty()
                });
                if empty {
                    val_map.remove(&key);
                }
            }
        }
    }

    pub(crate) fn upsert_record(&mut self, state: &RecordState) {
        self.remove_record(state.record_id);
        if state.is_shredded() || state.is_trashed() {
            return;
        }

        let mut recorded = Vec::new();
        for ((col, fld), val_map) in &mut self.indexes {
            if col != &state.collection {
                continue;
            }
            let key = state.fields.get(fld).map_or(ComparableValue::Null, |cell| {
                ComparableValue::from_field(&cell.value)
            });
            val_map
                .entry(key.clone())
                .or_default()
                .insert(state.record_id);
            recorded.push((col.clone(), fld.clone(), key));
        }

        if !recorded.is_empty() {
            self.reverse.insert(state.record_id, recorded);
        }
    }

    /// If `(collection, field)` is indexed, returns the exact set of active matching `RecordId`s.
    pub(crate) fn lookup_eq(
        &self,
        collection: &str,
        field: &str,
        value: &FieldValue,
    ) -> Option<Vec<RecordId>> {
        let val_map = self
            .indexes
            .get(&(collection.to_owned(), field.to_owned()))?;
        let key = ComparableValue::from_field(value);
        Some(
            val_map
                .get(&key)
                .map_or_default(|set| set.iter().copied().collect()),
        )
    }
}

enum FieldPredicate {
    Eq(String, FieldValue),
    Ne(String, FieldValue),
    Gt(String, FieldValue),
    Gte(String, FieldValue),
    Lt(String, FieldValue),
    Lte(String, FieldValue),
    Contains(String, String),
    ContainsCi(String, String),
    StartsWith(String, String),
    IsNull(String),
    IsNotNull(String),
    In(String, Vec<FieldValue>),
}

impl FieldPredicate {
    fn matches(&self, rec: &RecordState) -> bool {
        match self {
            Self::Eq(f, target) => field_comparable(rec, f) == ComparableValue::from_field(target),
            Self::Ne(f, target) => field_comparable(rec, f) != ComparableValue::from_field(target),
            Self::Gt(f, target) => field_comparable(rec, f) > ComparableValue::from_field(target),
            Self::Gte(f, target) => field_comparable(rec, f) >= ComparableValue::from_field(target),
            Self::Lt(f, target) => field_comparable(rec, f) < ComparableValue::from_field(target),
            Self::Lte(f, target) => field_comparable(rec, f) <= ComparableValue::from_field(target),
            Self::Contains(f, sub) => field_text(rec, f).is_some_and(|s| s.contains(sub.as_str())),
            Self::ContainsCi(f, sub_lower) => {
                field_text(rec, f).is_some_and(|s| s.to_lowercase().contains(sub_lower.as_str()))
            }
            Self::StartsWith(f, prefix) => {
                field_text(rec, f).is_some_and(|s| s.starts_with(prefix.as_str()))
            }
            Self::IsNull(f) => matches!(
                rec.fields.get(f).map(|c| &c.value),
                None | Some(FieldValue::Null)
            ),
            Self::IsNotNull(f) => !matches!(
                rec.fields.get(f).map(|c| &c.value),
                None | Some(FieldValue::Null)
            ),
            Self::In(f, targets) => {
                let actual = field_comparable(rec, f);
                targets
                    .iter()
                    .any(|t| ComparableValue::from_field(t) == actual)
            }
        }
    }
}

fn field_comparable(rec: &RecordState, field: &str) -> ComparableValue {
    rec.fields.get(field).map_or(ComparableValue::Null, |cell| {
        ComparableValue::from_field(&cell.value)
    })
}

fn field_text(rec: &RecordState, field: &str) -> Option<String> {
    match &rec.fields.get(field)?.value {
        FieldValue::Text(s) => Some(s.clone()),
        FieldValue::CollaborativeText(crdt) => Some(crdt.render_string()),
        _ => None,
    }
}

enum SortKey {
    Field(String, SortDirection),
    UpdatedAt(SortDirection),
}

type RecordFilterFn<'a> = Box<dyn Fn(&RecordState) -> bool + 'a>;

/// Fluent LINQ-like query builder over decrypted `Cadence` [`RecordState`]s.
///
/// Respects the global [`RecordFilter::Active`] soft-delete filter by default and automatically
/// accelerates `where_eq` clauses through [`CadenceEngine::index_field`] when available.
pub struct RecordQuery<'a, S: CadenceStore> {
    engine: &'a CadenceEngine<S>,
    epoch_key: &'a EpochKey,
    collection: Option<String>,
    filter: RecordFilter,
    predicates: Vec<FieldPredicate>,
    custom_predicates: Vec<RecordFilterFn<'a>>,
    sorts: Vec<SortKey>,
    skip: usize,
    take: Option<usize>,
}

impl<'a, S: CadenceStore> RecordQuery<'a, S> {
    pub(crate) fn new(
        engine: &'a CadenceEngine<S>,
        collection: Option<&str>,
        epoch_key: &'a EpochKey,
    ) -> Self {
        Self {
            engine,
            epoch_key,
            collection: collection.map(str::to_owned),
            filter: RecordFilter::Active,
            predicates: Vec::new(),
            custom_predicates: Vec::new(),
            sorts: Vec::new(),
            skip: 0,
            take: None,
        }
    }

    /// Overrides the global soft-delete filter (e.g., `RecordFilter::All` or `RecordFilter::Trashed`).
    #[must_use]
    pub const fn with_filter(mut self, filter: RecordFilter) -> Self {
        self.filter = filter;
        self
    }

    /// Includes soft-deleted (Trashed) records, mirroring EF Core's `IgnoreQueryFilters()`.
    #[must_use]
    pub const fn include_trashed(mut self) -> Self {
        self.filter = RecordFilter::All;
        self
    }

    /// Restricts results strictly to Trash-bin items (`RecordFilter::Trashed`).
    #[must_use]
    pub const fn only_trashed(mut self) -> Self {
        self.filter = RecordFilter::Trashed;
        self
    }

    /// Filters records where `field == value` (uses $O(1)$ [`LocalFieldIndex`] when registered).
    #[must_use]
    pub fn where_eq(mut self, field: &str, value: impl IntoFieldValue) -> Self {
        self.predicates.push(FieldPredicate::Eq(
            field.to_owned(),
            value.into_field_value(),
        ));
        self
    }

    /// Filters records where `field != value`.
    #[must_use]
    pub fn where_ne(mut self, field: &str, value: impl IntoFieldValue) -> Self {
        self.predicates.push(FieldPredicate::Ne(
            field.to_owned(),
            value.into_field_value(),
        ));
        self
    }

    /// Filters records where `field > value`.
    #[must_use]
    pub fn where_gt(mut self, field: &str, value: impl IntoFieldValue) -> Self {
        self.predicates.push(FieldPredicate::Gt(
            field.to_owned(),
            value.into_field_value(),
        ));
        self
    }

    /// Filters records where `field >= value`.
    #[must_use]
    pub fn where_gte(mut self, field: &str, value: impl IntoFieldValue) -> Self {
        self.predicates.push(FieldPredicate::Gte(
            field.to_owned(),
            value.into_field_value(),
        ));
        self
    }

    /// Filters records where `field < value`.
    #[must_use]
    pub fn where_lt(mut self, field: &str, value: impl IntoFieldValue) -> Self {
        self.predicates.push(FieldPredicate::Lt(
            field.to_owned(),
            value.into_field_value(),
        ));
        self
    }

    /// Filters records where `field <= value`.
    #[must_use]
    pub fn where_lte(mut self, field: &str, value: impl IntoFieldValue) -> Self {
        self.predicates.push(FieldPredicate::Lte(
            field.to_owned(),
            value.into_field_value(),
        ));
        self
    }

    /// Case-sensitive substring match on `Text` or `CollaborativeText` fields.
    #[must_use]
    pub fn where_contains(mut self, field: &str, substr: &str) -> Self {
        self.predicates.push(FieldPredicate::Contains(
            field.to_owned(),
            substr.to_owned(),
        ));
        self
    }

    /// Case-insensitive substring match on `Text` or `CollaborativeText` fields.
    #[must_use]
    pub fn where_contains_ci(mut self, field: &str, substr: &str) -> Self {
        self.predicates.push(FieldPredicate::ContainsCi(
            field.to_owned(),
            substr.to_lowercase(),
        ));
        self
    }

    /// Prefix match on `Text` or `CollaborativeText` fields.
    #[must_use]
    pub fn where_starts_with(mut self, field: &str, prefix: &str) -> Self {
        self.predicates.push(FieldPredicate::StartsWith(
            field.to_owned(),
            prefix.to_owned(),
        ));
        self
    }

    /// Filters records where `field` is missing or `FieldValue::Null`.
    #[must_use]
    pub fn where_is_null(mut self, field: &str) -> Self {
        self.predicates
            .push(FieldPredicate::IsNull(field.to_owned()));
        self
    }

    /// Filters records where `field` is present and non-`Null`.
    #[must_use]
    pub fn where_is_not_null(mut self, field: &str) -> Self {
        self.predicates
            .push(FieldPredicate::IsNotNull(field.to_owned()));
        self
    }

    /// Filters records where `field` equals any value in `values`.
    #[must_use]
    pub fn where_in<V: IntoFieldValue>(
        mut self,
        field: &str,
        values: impl IntoIterator<Item = V>,
    ) -> Self {
        let converted = values
            .into_iter()
            .map(IntoFieldValue::into_field_value)
            .collect();
        self.predicates
            .push(FieldPredicate::In(field.to_owned(), converted));
        self
    }

    /// Attaches an arbitrary Rust predicate over the decrypted [`RecordState`].
    #[must_use]
    pub fn where_fn<F>(mut self, predicate: F) -> Self
    where
        F: Fn(&RecordState) -> bool + 'a,
    {
        self.custom_predicates.push(Box::new(predicate));
        self
    }

    /// Sorts results ascending by `field` (chainable for multi-key sorting).
    #[must_use]
    pub fn order_by_asc(mut self, field: &str) -> Self {
        self.sorts
            .push(SortKey::Field(field.to_owned(), SortDirection::Asc));
        self
    }

    /// Sorts results descending by `field` (chainable for multi-key sorting).
    #[must_use]
    pub fn order_by_desc(mut self, field: &str) -> Self {
        self.sorts
            .push(SortKey::Field(field.to_owned(), SortDirection::Desc));
        self
    }

    /// Secondary ascending sort tie-breaker (alias for readability matching LINQ `ThenBy`).
    #[must_use]
    pub fn then_by_asc(self, field: &str) -> Self {
        self.order_by_asc(field)
    }

    /// Secondary descending sort tie-breaker (alias for readability matching LINQ `ThenByDescending`).
    #[must_use]
    pub fn then_by_desc(self, field: &str) -> Self {
        self.order_by_desc(field)
    }

    /// Sorts results by record `updated_at` `Hlc` timestamp (`SortDirection::Desc` = newest first).
    #[must_use]
    pub fn order_by_updated(mut self, dir: SortDirection) -> Self {
        self.sorts.push(SortKey::UpdatedAt(dir));
        self
    }

    /// Skips the first `count` matching records (pagination offset).
    #[must_use]
    pub const fn skip(mut self, count: usize) -> Self {
        self.skip = count;
        self
    }

    /// Caps the number of returned records (pagination page size).
    #[must_use]
    pub const fn take(mut self, limit: usize) -> Self {
        self.take = Some(limit);
        self
    }

    fn load_candidates(&self) -> Result<Vec<RecordState>, CadenceError> {
        // Fast path: when querying active records in a named collection with an indexed `where_eq`,
        // intersect all indexed candidate ID sets and decrypt ONLY those matching rows!
        if self.filter == RecordFilter::Active
            && let Some(ref col) = self.collection
        {
            let mut intersected: Option<BTreeSet<RecordId>> = None;
            for pred in &self.predicates {
                if let FieldPredicate::Eq(field, val) = pred
                    && let Some(ids) = self.engine.lookup_indexed_eq(col, field, val)
                {
                    let next: BTreeSet<RecordId> = ids.into_iter().collect();
                    intersected = Some(match intersected {
                        Some(prev) => prev.intersection(&next).copied().collect(),
                        None => next,
                    });
                }
            }
            if let Some(candidate_ids) = intersected {
                let mut out = Vec::with_capacity(candidate_ids.len());
                for id in candidate_ids {
                    if let Some(rec) = self.engine.get_record(id, self.epoch_key)?
                        && rec.matches_filter(self.filter)
                    {
                        out.push(rec);
                    }
                }
                return Ok(out);
            }
        }

        self.engine
            .query_records(self.collection.as_deref(), self.filter, self.epoch_key)
    }

    /// Executes the query and returns all matching [`RecordState`]s after filtering, sorting,
    /// `skip`, and `take`.
    pub fn to_vec(self) -> Result<Vec<RecordState>, CadenceError> {
        let mut results: Vec<RecordState> = self
            .load_candidates()?
            .into_iter()
            .filter(|rec| {
                self.predicates.iter().all(|p| p.matches(rec))
                    && self.custom_predicates.iter().all(|f| f(rec))
            })
            .collect();

        if !self.sorts.is_empty() {
            results.sort_by(|a, b| compare_records(a, b, &self.sorts));
        }

        let iter = results.into_iter().skip(self.skip);
        Ok(match self.take {
            Some(limit) => iter.take(limit).collect(),
            None => iter.collect(),
        })
    }

    /// Returns the first matching record, or `Ok(None)` if empty (mirrors EF `FirstOrDefault`).
    pub fn first_or_default(self) -> Result<Option<RecordState>, CadenceError> {
        Ok(self.take(1).to_vec()?.into_iter().next())
    }

    /// Returns the single matching record, `Ok(None)` if empty, or `Err(InvalidOperation)` if
    /// more than one record matches (mirrors EF `SingleOrDefault`).
    pub fn single_or_default(self) -> Result<Option<RecordState>, CadenceError> {
        let mut items = self.take(2).to_vec()?;
        if items.len() > 1 {
            return Err(CadenceError::InvalidOperation);
        }
        Ok(items.pop())
    }

    /// Returns the number of matching records (after predicates, ignoring `skip`/`take`).
    pub fn count(self) -> Result<usize, CadenceError> {
        Ok(self
            .load_candidates()?
            .into_iter()
            .filter(|rec| {
                self.predicates.iter().all(|p| p.matches(rec))
                    && self.custom_predicates.iter().all(|f| f(rec))
            })
            .count())
    }

    /// Returns `true` if at least one record matches the query (mirrors LINQ `Any`).
    pub fn any(self) -> Result<bool, CadenceError> {
        Ok(self.first_or_default()?.is_some())
    }
}

fn compare_records(a: &RecordState, b: &RecordState, sorts: &[SortKey]) -> Ordering {
    for key in sorts {
        let ord = match key {
            SortKey::Field(f, dir) => {
                let c = field_comparable(a, f).cmp(&field_comparable(b, f));
                if *dir == SortDirection::Desc {
                    c.reverse()
                } else {
                    c
                }
            }
            SortKey::UpdatedAt(dir) => {
                let c = a.updated_at.cmp(&b.updated_at);
                if *dir == SortDirection::Desc {
                    c.reverse()
                } else {
                    c
                }
            }
        };
        if ord != Ordering::Equal {
            return ord;
        }
    }
    a.record_id.as_bytes().cmp(b.record_id.as_bytes())
}

type EntityFilterFn<'a, T> = Box<dyn Fn(&T) -> bool + 'a>;

/// Strongly-typed LINQ-like query builder returning hydrated [`CantusEntity`] instances `T`.
pub struct TypedQuery<'a, S: CadenceStore, T: CantusEntity> {
    inner: RecordQuery<'a, S>,
    entity_predicates: Vec<EntityFilterFn<'a, T>>,
    _marker: PhantomData<T>,
}

impl<'a, S: CadenceStore, T: CantusEntity> TypedQuery<'a, S, T> {
    pub(crate) fn new(engine: &'a CadenceEngine<S>, epoch_key: &'a EpochKey) -> Self {
        Self {
            inner: RecordQuery::new(engine, Some(T::COLLECTION), epoch_key),
            entity_predicates: Vec::new(),
            _marker: PhantomData,
        }
    }

    /// Overrides the global soft-delete filter.
    #[must_use]
    pub fn with_filter(mut self, filter: RecordFilter) -> Self {
        self.inner = self.inner.with_filter(filter);
        self
    }

    /// Includes soft-deleted (Trashed) records (`IgnoreQueryFilters`).
    #[must_use]
    pub fn include_trashed(mut self) -> Self {
        self.inner = self.inner.include_trashed();
        self
    }

    /// Restricts results strictly to Trash-bin items.
    #[must_use]
    pub fn only_trashed(mut self) -> Self {
        self.inner = self.inner.only_trashed();
        self
    }

    /// Filters where `field == value` (uses $O(1)$ [`LocalFieldIndex`] when registered).
    #[must_use]
    pub fn where_eq(mut self, field: &str, value: impl IntoFieldValue) -> Self {
        self.inner = self.inner.where_eq(field, value);
        self
    }

    /// Filters where `field != value`.
    #[must_use]
    pub fn where_ne(mut self, field: &str, value: impl IntoFieldValue) -> Self {
        self.inner = self.inner.where_ne(field, value);
        self
    }

    /// Filters where `field > value`.
    #[must_use]
    pub fn where_gt(mut self, field: &str, value: impl IntoFieldValue) -> Self {
        self.inner = self.inner.where_gt(field, value);
        self
    }

    /// Filters where `field >= value`.
    #[must_use]
    pub fn where_gte(mut self, field: &str, value: impl IntoFieldValue) -> Self {
        self.inner = self.inner.where_gte(field, value);
        self
    }

    /// Filters where `field < value`.
    #[must_use]
    pub fn where_lt(mut self, field: &str, value: impl IntoFieldValue) -> Self {
        self.inner = self.inner.where_lt(field, value);
        self
    }

    /// Filters where `field <= value`.
    #[must_use]
    pub fn where_lte(mut self, field: &str, value: impl IntoFieldValue) -> Self {
        self.inner = self.inner.where_lte(field, value);
        self
    }

    /// Case-sensitive substring match on `Text` or `CollaborativeText`.
    #[must_use]
    pub fn where_contains(mut self, field: &str, substr: &str) -> Self {
        self.inner = self.inner.where_contains(field, substr);
        self
    }

    /// Case-insensitive substring match on `Text` or `CollaborativeText`.
    #[must_use]
    pub fn where_contains_ci(mut self, field: &str, substr: &str) -> Self {
        self.inner = self.inner.where_contains_ci(field, substr);
        self
    }

    /// Prefix match on `Text` or `CollaborativeText`.
    #[must_use]
    pub fn where_starts_with(mut self, field: &str, prefix: &str) -> Self {
        self.inner = self.inner.where_starts_with(field, prefix);
        self
    }

    /// Filters where `field` is missing or `Null`.
    #[must_use]
    pub fn where_is_null(mut self, field: &str) -> Self {
        self.inner = self.inner.where_is_null(field);
        self
    }

    /// Filters where `field` is present and non-`Null`.
    #[must_use]
    pub fn where_is_not_null(mut self, field: &str) -> Self {
        self.inner = self.inner.where_is_not_null(field);
        self
    }

    /// Filters where `field` equals any value in `values`.
    #[must_use]
    pub fn where_in<V: IntoFieldValue>(
        mut self,
        field: &str,
        values: impl IntoIterator<Item = V>,
    ) -> Self {
        self.inner = self.inner.where_in(field, values);
        self
    }

    /// Attaches a strongly-typed Rust predicate over the hydrated entity `&T` (mirrors LINQ `.Where(x => ...)`).
    #[must_use]
    pub fn where_entity<F>(mut self, predicate: F) -> Self
    where
        F: Fn(&T) -> bool + 'a,
    {
        self.entity_predicates.push(Box::new(predicate));
        self
    }

    /// Sorts ascending by `field`.
    #[must_use]
    pub fn order_by_asc(mut self, field: &str) -> Self {
        self.inner = self.inner.order_by_asc(field);
        self
    }

    /// Sorts descending by `field`.
    #[must_use]
    pub fn order_by_desc(mut self, field: &str) -> Self {
        self.inner = self.inner.order_by_desc(field);
        self
    }

    /// Secondary ascending sort key.
    #[must_use]
    pub fn then_by_asc(mut self, field: &str) -> Self {
        self.inner = self.inner.then_by_asc(field);
        self
    }

    /// Secondary descending sort key.
    #[must_use]
    pub fn then_by_desc(mut self, field: &str) -> Self {
        self.inner = self.inner.then_by_desc(field);
        self
    }

    /// Sorts by record `updated_at` `Hlc`.
    #[must_use]
    pub fn order_by_updated(mut self, dir: SortDirection) -> Self {
        self.inner = self.inner.order_by_updated(dir);
        self
    }

    /// Skips `count` matching entities (applied after any `where_entity` closures too).
    #[must_use]
    pub fn skip(mut self, count: usize) -> Self {
        self.inner = self.inner.skip(count);
        self
    }

    /// Caps the result set at `limit` matching entities.
    #[must_use]
    pub fn take(mut self, limit: usize) -> Self {
        self.inner = self.inner.take(limit);
        self
    }

    /// Executes the query and hydrates every matching entity into `Vec<T>`.
    pub fn to_vec(self) -> Result<Vec<T>, CadenceError> {
        if self.entity_predicates.is_empty() {
            let rows = self.inner.to_vec()?;
            let mut out = Vec::with_capacity(rows.len());
            for rec in &rows {
                out.push(T::from_record(&EntityReader::new(rec))?);
            }
            return Ok(out);
        }

        // When entity-level closures are present, defer skip/take until after hydrating & filtering.
        let skip = self.inner.skip;
        let take = self.inner.take;
        let mut inner = self.inner;
        inner.skip = 0;
        inner.take = None;
        let rows = inner.to_vec()?;

        let mut hydrated = Vec::new();
        for rec in &rows {
            let entity = T::from_record(&EntityReader::new(rec))?;
            if self.entity_predicates.iter().all(|pred| pred(&entity)) {
                hydrated.push(entity);
            }
        }

        let iter = hydrated.into_iter().skip(skip);
        Ok(match take {
            Some(limit) => iter.take(limit).collect(),
            None => iter.collect(),
        })
    }

    /// Returns the first matching hydrated entity, or `Ok(None)`.
    pub fn first_or_default(self) -> Result<Option<T>, CadenceError> {
        Ok(self.take(1).to_vec()?.into_iter().next())
    }

    /// Returns the single matching entity, `Ok(None)` if empty, or `Err(InvalidOperation)` if >1 match.
    pub fn single_or_default(self) -> Result<Option<T>, CadenceError> {
        let mut items = self.take(2).to_vec()?;
        if items.len() > 1 {
            return Err(CadenceError::InvalidOperation);
        }
        Ok(items.pop())
    }

    /// Counts matching entities.
    pub fn count(self) -> Result<usize, CadenceError> {
        if self.entity_predicates.is_empty() {
            return self.inner.count();
        }
        let mut q = self;
        q.inner.skip = 0;
        q.inner.take = None;
        Ok(q.to_vec()?.len())
    }

    /// Returns `true` if at least one entity matches.
    pub fn any(self) -> Result<bool, CadenceError> {
        Ok(self.first_or_default()?.is_some())
    }
}

/// Read-only EF-Core `DbSet<T>` view over one typed [`CantusEntity`] collection.
pub struct TypedCollection<'a, S: CadenceStore, T: CantusEntity> {
    engine: &'a CadenceEngine<S>,
    epoch_key: &'a EpochKey,
    _marker: PhantomData<T>,
}

impl<'a, S: CadenceStore, T: CantusEntity> TypedCollection<'a, S, T> {
    pub(crate) const fn new(engine: &'a CadenceEngine<S>, epoch_key: &'a EpochKey) -> Self {
        Self {
            engine,
            epoch_key,
            _marker: PhantomData,
        }
    }

    /// Fetches one active entity by [`RecordId`] (`Ok(None)` if missing, trashed, or shredded).
    pub fn find(&self, id: RecordId) -> Result<Option<T>, CadenceError> {
        self.engine.get_entity::<T>(id, self.epoch_key)
    }

    /// Fetches one entity by [`RecordId`] using an explicit [`RecordFilter`].
    pub fn find_with_filter(
        &self,
        id: RecordId,
        filter: RecordFilter,
    ) -> Result<Option<T>, CadenceError> {
        self.engine
            .get_entity_with_filter::<T>(id, filter, self.epoch_key)
    }

    /// Starts a fluent LINQ-like [`TypedQuery`] over `T::COLLECTION`.
    pub fn query(&self) -> TypedQuery<'a, S, T> {
        TypedQuery::new(self.engine, self.epoch_key)
    }

    /// Lists all active entities in this collection.
    pub fn list_active(&self) -> Result<Vec<T>, CadenceError> {
        self.query().to_vec()
    }

    /// Counts all active entities in this collection.
    pub fn count_active(&self) -> Result<usize, CadenceError> {
        self.query().count()
    }

    /// Searches indexed text & collaborative text fields of `T` (exact + prefix ranked).
    pub fn search(
        &self,
        query: &str,
        mode: SearchMode,
        limit: usize,
    ) -> Result<Vec<(T, SearchHit)>, CadenceError> {
        self.engine
            .search_entities::<T>(query, mode, limit, self.epoch_key)
    }
}

/// Mutable EF-Core `DbSet<T>` handle supporting both fluent queries and typed saves/deletes.
pub struct TypedCollectionMut<'a, S: CadenceStore, T: CantusEntity> {
    engine: &'a mut CadenceEngine<S>,
    epoch_key: &'a EpochKey,
    _marker: PhantomData<T>,
}

impl<'a, S: CadenceStore, T: CantusEntity> TypedCollectionMut<'a, S, T> {
    pub(crate) const fn new(engine: &'a mut CadenceEngine<S>, epoch_key: &'a EpochKey) -> Self {
        Self {
            engine,
            epoch_key,
            _marker: PhantomData,
        }
    }

    /// Fetches one active entity by [`RecordId`].
    pub fn find(&self, id: RecordId) -> Result<Option<T>, CadenceError> {
        self.engine.get_entity::<T>(id, self.epoch_key)
    }

    /// Starts a fluent LINQ-like [`TypedQuery`] over `T::COLLECTION`.
    pub fn query(&self) -> TypedQuery<'_, S, T> {
        TypedQuery::new(self.engine, self.epoch_key)
    }

    /// Saves `entity` using dirty-field diffing in a single atomic storage batch.
    pub fn save(&mut self, entity: &T, now_ms: u64) -> Result<SaveSummary, CadenceError> {
        self.engine.save_entity(entity, self.epoch_key, now_ms)
    }

    /// Soft-deletes an entity by `id` (moves to Trash).
    pub fn soft_delete(&mut self, id: RecordId, now_ms: u64) -> Result<(), CadenceError> {
        let _ = self
            .engine
            .soft_delete(id, T::COLLECTION, self.epoch_key, now_ms)?;
        Ok(())
    }

    /// Restores a previously soft-deleted entity from Trash.
    pub fn restore_from_trash(&mut self, id: RecordId, now_ms: u64) -> Result<(), CadenceError> {
        let _ = self
            .engine
            .restore_from_trash(id, T::COLLECTION, self.epoch_key, now_ms)?;
        Ok(())
    }

    /// Permanently hard-deletes and crypto-shreds an entity by `id`.
    pub fn shred(&mut self, id: RecordId, now_ms: u64) -> Result<(), CadenceError> {
        let _ = self
            .engine
            .shred_record(id, T::COLLECTION, self.epoch_key, now_ms)?;
        Ok(())
    }
}
