//! Synchronous change notifications (`SaveChangesInterceptor`-style hooks) fired after local
//! commits, batched [`crate::UnitOfWork::save_changes`], and remote sync merges.

use std::collections::BTreeMap;

use cantus_tonic::{Hlc, RecordId};

/// Origin of a materialized record mutation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ChangeSource {
    /// Committed locally by this `CadenceEngine` instance (single op or `UnitOfWork`).
    Local,
    /// Pulled and merged from a remote blind relay or LAN peer via `sync_with` / `ingest_remote_op`.
    RemoteSync,
}

/// Lifecycle transition observed on a record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ChangeKind {
    /// Record was created or one or more of its fields were updated.
    Upserted,
    /// Record was moved to Trash (soft-deleted).
    SoftDeleted,
    /// Record was restored from Trash.
    Restored,
    /// Record was permanently hard-deleted and crypto-shredded.
    Shredded,
}

/// Event delivered to registered `CadenceEngine` change listeners after durable persistence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChangeEvent {
    /// Affected record identifier.
    pub record_id: RecordId,
    /// Collection owning the record.
    pub collection: String,
    /// Lifecycle transition kind.
    pub kind: ChangeKind,
    /// Whether the mutation originated locally or arrived via remote sync.
    pub source: ChangeSource,
    /// Causal timestamp of the committed change.
    pub hlc: Hlc,
    /// Field names modified in this commit (empty for Trash/Restore/Shred transitions).
    pub changed_fields: Vec<String>,
}

/// Opaque registration identifier returned by [`crate::CadenceEngine::on_change`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChangeListenerId(u64);

type ListenerFn = Box<dyn Fn(&ChangeEvent) + Send + Sync>;

/// Thread-safe registry of synchronous `CadenceEngine` change listeners.
#[derive(Default)]
pub(crate) struct ChangeHub {
    next_id: u64,
    listeners: BTreeMap<ChangeListenerId, ListenerFn>,
}

impl ChangeHub {
    pub(crate) fn add<F>(&mut self, listener: F) -> ChangeListenerId
    where
        F: Fn(&ChangeEvent) + Send + Sync + 'static,
    {
        self.next_id = self.next_id.saturating_add(1);
        let id = ChangeListenerId(self.next_id);
        self.listeners.insert(id, Box::new(listener));
        id
    }

    pub(crate) fn remove(&mut self, id: ChangeListenerId) -> bool {
        self.listeners.remove(&id).is_some()
    }

    pub(crate) fn emit(&self, event: &ChangeEvent) {
        for listener in self.listeners.values() {
            listener(event);
        }
    }
}
