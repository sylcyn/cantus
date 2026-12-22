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
pub mod outbox;
pub mod ports;
pub mod service;

#[cfg(feature = "lan-p2p")]
pub use adapters::lan::{
    BEACON_PACKET_LEN, DiscoveredPeer, DiscoveryBeacon, DiscoveryKey, LanBeaconSocket, LanPeerNode,
    LanPeerNodeBuilder, LanPeerTransport, LanPeerTransportBuilder,
};
pub use adapters::memory::MemoryCadenceStore;
pub use adapters::relay::BlindRelayHub;
#[cfg(feature = "sqlite")]
pub use adapters::sqlite::{SharedSqliteConnection, SqliteCadenceStore};
pub use adapters::wire::{
    MAX_HANDSHAKE_FRAME_LEN, MAX_WIRE_FRAME_LEN, SyncWireRequest, SyncWireResponse,
    dispatch_sync_request, read_length_prefixed, read_length_prefixed_limited,
    write_length_prefixed,
};
pub use cantus_fermata::EnvelopeMode;
pub use cantus_tonic::{DeviceId, Hlc, OctaveId, OpusId, RecordFilter, RecordId};
pub use domain::blobs::{
    BlobManifest, DEFAULT_BLOB_CHUNK_BYTES, EncryptedBlobChunk, open_blob_chunks, seal_blob_chunks,
};
pub use domain::entity::{
    CantusEntity, EntityFieldWrite, EntityReader, EntityWriter, FromFieldValue, IntoFieldValue,
};
pub use domain::ops::{EncryptedOpEnvelope, MAX_OP_ENVELOPE_BYTES, OpId, SyncOp, SyncOpKind};
pub use domain::presence::{
    DEFAULT_PRESENCE_TTL_MS, EncryptedPresenceFrame, PresenceTracker, PresenceUpdate,
};
pub use domain::record::{ConflictPolicy, FieldCell, FieldConflict, FieldValue, RecordState};
pub use domain::schema::{EntitySchema, FieldSpec, SchemaBuilder, SchemaError, SchemaIssue};
pub use domain::text_crdt::{CharId, CursorAnchor, TextCrdt, TextOp};
pub use error::CadenceError;
pub use ports::store::{
    CadenceStore, MAX_PERSISTED_QUARANTINE, MAX_UNAUTHENTICATED_QUARANTINE, PendingRecordPurge,
    QuarantinedOpEnvelope, StoredRecordRow,
};
pub use ports::transport::{MAX_PULL_RESPONSE_BYTES, SyncTransport, pull_budget_prefix_len};
pub use service::archive::{
    ArchiveExportOptions, ArchiveHeader, ArchiveKey, ArchiveKeyMode, ArchiveScope,
    BackupDescriptor, GfsRetentionPolicy, GfsRetentionPolicyBuilder, ImportMode, ImportSummary,
    OctaveArchive, RetentionPlan,
};
pub use service::engine::{CadenceEngine, MAX_RECORD_SNAPSHOT_BYTES, QuarantinedOp, SyncSummary};
pub use service::hooks::{ChangeEvent, ChangeKind, ChangeListenerId, ChangeSource};
pub use service::query::{
    Page, RecordQuery, SortDirection, TypedCollection, TypedCollectionMut, TypedQuery,
};
pub use service::search::{SearchHit, SearchMode};
pub use service::unit_of_work::{SaveSummary, UnitOfWork};

/// Logical sub-channel over a `SyncTransport` connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum SyncChannel {
    /// Durable encrypted CRDT operations persisted to local storage and synced after offline gaps.
    DurableOps = 0x01,
    /// Ephemeral in-memory presence updates (live cursors, selections, typing state).
    EphemeralPresence = 0x02,
}
