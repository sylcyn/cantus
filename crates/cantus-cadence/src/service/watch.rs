//! Detached declarative queries and redacted engine diagnostics.
use super::query::{FieldPredicate, RecordQuery, SortKey};
use crate::{CadenceEngine, CadenceError, CadenceStore, RecordFilter, RecordState, SyncSummary};
use cantus_fermata::EpochKey;

/// Outcome of the last call, independent of current queue depths.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SyncAttempt {
    /// Successful transport call, including partial progress.
    Completed(SyncSummary),
    /// No complete summary was returned.
    Failed,
}

/// Reusable query data. Contains neither the data source nor its key.
#[derive(Clone)]
pub struct RecordPlan {
    pub(super) collection: Option<String>,
    pub(super) filter: RecordFilter,
    pub(super) predicates: Vec<FieldPredicate>,
    pub(super) sorts: Vec<SortKey>,
    pub(super) skip: usize,
    pub(super) take: Option<usize>,
}
impl RecordPlan {
    /// Explicit page bound, if one was provided.
    pub const fn limit(&self) -> Option<usize> {
        self.take
    }

    /// Run the original query with visibility checked before ordering and
    /// pagination. Candidate counts are workspace-private instrumentation.
    pub fn execute<S: CadenceStore>(
        &self,
        engine: &CadenceEngine<S>,
        key: &EpochKey,
        visible: impl Fn(&RecordState) -> bool,
    ) -> Result<(Vec<RecordState>, usize), CadenceError> {
        self.execute_mapped(engine, key, None, visible)
    }

    /// Check names against the receiving descriptor, including detached plans.
    pub fn validate_schema(&self, schema: &crate::EntitySchema) -> Result<(), crate::SchemaError> {
        if self.collection.as_deref() != Some(schema.collection()) {
            return Err(schema.error(schema.collection(), crate::SchemaIssue::EntityMismatch));
        }
        for predicate in &self.predicates {
            schema.resolve(predicate.field())?;
        }
        for sort in &self.sorts {
            if let SortKey::Field(field, _) = sort {
                schema.resolve(field)?;
            }
        }
        Ok(())
    }

    /// Resolve logical predicates and sort keys against physical snapshots.
    pub fn execute_mapped<S: CadenceStore>(
        &self,
        engine: &CadenceEngine<S>,
        key: &EpochKey,
        schema: Option<&crate::EntitySchema>,
        visible: impl Fn(&RecordState) -> bool,
    ) -> Result<(Vec<RecordState>, usize), CadenceError> {
        if let Some(schema) = schema {
            self.validate_schema(schema).map_err(CadenceError::Schema)?;
        }
        RecordQuery::bind(engine, key, self).execute(schema, visible)
    }
}
