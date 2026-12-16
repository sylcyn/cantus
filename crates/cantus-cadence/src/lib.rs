//! `cantus-cadence` — Offline-first encrypted CRDT synchronization, collaborative text editing,
//! ephemeral cursor presence, chunked encrypted attachments, and transport-agnostic sync.
//!
//! Organized strictly along Clean Architecture & DDD boundaries:
//! * [`domain`] — Pure deterministic field CRDT (`RecordState`), causal RGA `TextCrdt`,
//!   `Fermata`-sealed `SyncOp`s, ephemeral `PresenceTracker`, and chunked `BlobManifest`s.
//! * [`ports`] — Storage-agnostic [`CadenceStore`] and transport-agnostic [`SyncTransport`].
//! * [`service`] — [`CadenceEngine`] orchestrating offline edits, `RecordFilter` queries,
//!   two-stage Trash/Shred lifecycle, and blind relay sync.
//! * [`adapters`] — `MemoryCadenceStore`, `BlindRelayHub`, pure-Rust dialect migrations,
//!   and optional feature-gated `SqliteCadenceStore` (`from_shared`).

pub mod adapters;
pub mod domain;
pub mod error;
pub mod ports;
pub mod service;

pub use adapters::memory::MemoryCadenceStore;
pub use adapters::relay::BlindRelayHub;
#[cfg(feature = "sqlite")]
pub use adapters::sqlite::{SharedSqliteConnection, SqliteCadenceStore};
pub use cantus_core::{DeviceId, Hlc, OctaveId, OpusId, RecordFilter, RecordId};
pub use cantus_fermata::EnvelopeMode;
pub use domain::blobs::{
    BlobManifest, DEFAULT_BLOB_CHUNK_BYTES, EncryptedBlobChunk, open_blob_chunks, seal_blob_chunks,
};
pub use domain::ops::{EncryptedOpEnvelope, OpId, SyncOp, SyncOpKind};
pub use domain::presence::{
    DEFAULT_PRESENCE_TTL_MS, EncryptedPresenceFrame, PresenceTracker, PresenceUpdate,
};
pub use domain::record::{ConflictPolicy, FieldCell, FieldConflict, FieldValue, RecordState};
pub use domain::text_crdt::{CharId, CursorAnchor, TextCrdt, TextOp};
pub use error::CadenceError;
pub use ports::store::{CadenceStore, StoredRecordRow};
pub use ports::transport::SyncTransport;
pub use service::engine::{CadenceEngine, SyncSummary};

/// Logical sub-channel over a `SyncTransport` connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum SyncChannel {
    /// Durable encrypted CRDT operations persisted to local storage and synced after offline gaps.
    DurableOps = 0x01,
    /// Ephemeral in-memory presence updates (live cursors, selections, typing state).
    EphemeralPresence = 0x02,
}
