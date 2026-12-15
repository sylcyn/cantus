//! `cantus-keysig` — Optional offline authorization policy engine (RBAC / ABAC / `ReBAC`).

pub use cantus_core::{GroupId, OctaveId, OpusId, UserId};

/// Authorization decision returned by local policy evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Decision {
    /// Access is explicitly permitted.
    Allow,
    /// Access is denied.
    Deny,
}
