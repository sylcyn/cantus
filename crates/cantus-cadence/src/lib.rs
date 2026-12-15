//! `cantus-cadence` — Offline-first encrypted CRDT synchronization, ephemeral cursor presence,
//! and transport-agnostic relay / LAN peer sync.

pub use cantus_core::{DeviceId, Hlc, OctaveId, OpusId, RecordId};
pub use cantus_fermata::EnvelopeMode;

/// Logical sub-channel over a `SyncTransport` connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum SyncChannel {
    /// Durable encrypted CRDT operations persisted to local storage and synced after offline gaps.
    DurableOps = 0x01,
    /// Ephemeral in-memory presence updates (live cursors, selections, typing state).
    EphemeralPresence = 0x02,
}
