//! `cantus-clef` — Zero-knowledge identity, authentication, and multi-mode broker library.

pub use cantus_core::{GroupId, OctaveId, OpusId, UserId};
pub use cantus_fermata::EnvelopeMode;

/// Operating mode for the `Clef` identity provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ClefMode {
    /// Standalone embedded local encrypted store inside a single application.
    Embedded,
    /// Shared local IPC vault broker for multi-application offline authentication on one device.
    LocalBroker,
    /// Network identity node (`cantus-broker`) serving a home LAN or multi-location organization.
    NetworkNode,
}
