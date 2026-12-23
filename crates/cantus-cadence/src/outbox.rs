//! Optional commit port for encrypted, destination-specific delivery.
use crate::{CadenceError, CadenceStore, EncryptedOpEnvelope, RecordId, StoredRecordRow};
use std::collections::BTreeMap;

/// Exact revisions observed before preparing a batch. None requires absence.
pub type Revisions = BTreeMap<RecordId, Option<StoredRecordRow>>;

/// Immutable staged business changes.
pub struct Batch<'a> {
    /// Permanently purged IDs.
    pub purges: &'a [RecordId],
    /// New encrypted operations.
    pub operations: &'a [EncryptedOpEnvelope],
    /// Final encrypted snapshots.
    pub snapshots: &'a [StoredRecordRow],
}

/// One pending destination of a committed event.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Intent {
    /// Stable event ID shared by all its destinations.
    pub id: [u8; 16],
    /// Stable routing key, independent of configuration order.
    pub destination: u32,
    /// Original enqueue time.
    pub created_ms: u64,
    /// Sealed application payload.
    pub sealed: Vec<u8>,
}

/// Implement only when revisions, capacity, business state and intents can
/// be checked and committed under a single lock or database transaction.
pub trait AtomicOutboxStore: CadenceStore {
    /// Initialise optional storage before accepting work.
    fn prepare_outbox(&self) -> Result<(), CadenceError>;
    /// Reject stale revisions or excess destination slots without any writes.
    fn commit_with_intents(
        &self,
        batch: Batch<'_>,
        expected: &Revisions,
        intents: &[Intent],
        capacity: usize,
    ) -> Result<(), CadenceError>;
    /// Count outstanding slots and find the oldest enqueue without loading payloads.
    fn pending_summary(&self) -> Result<(usize, Option<u64>), CadenceError>;
    /// Last pending sequence for this event, or for the entire queue when unfiltered.
    /// Zero denotes no matching pending destination.
    fn pending_end(&self, id: Option<[u8; 16]>) -> Result<u64, CadenceError>;
    /// Fetch at most limit entries in ascending sequence order in (after, through].
    fn pending_page(
        &self,
        after: u64,
        through: u64,
        limit: usize,
    ) -> Result<Vec<(u64, Intent)>, CadenceError>;
    /// Delete just the accepted destination. Repeated acknowledgements are harmless.
    fn acknowledge(&self, id: [u8; 16], destination: u32) -> Result<(), CadenceError>;
}
