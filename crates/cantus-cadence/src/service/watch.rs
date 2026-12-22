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
        RecordQuery::bind(engine, key, self).execute(visible)
    }
}
