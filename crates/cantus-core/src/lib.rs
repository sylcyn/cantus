//! `cantus-core` — Zero-dependency foundational types for the Cantus toolkit.
//!
//! Includes:
//! * Strongly-typed 128-bit domain identifiers (`OpusId`, `OctaveId`, `GroupId`, `UserId`, `DeviceId`, `RecordId`).
//! * Hardened zeroize-on-drop byte buffers (`SecretBytes`) with constant-time comparison and redacted formatting.
//! * Bounded-drift Hybrid Logical Clocks (`Hlc`) for deterministic CRDT ordering.
//! * Deterministic canonical binary wire encoding/decoding (`codec`) suitable for signing and hashing.

pub mod codec;
pub mod error;
pub mod hlc;
pub mod id;
pub mod migration;
pub mod secret;
pub mod version;

pub use error::CoreError;
pub use hlc::Hlc;
pub use id::{DeviceId, GroupId, OctaveId, OpusId, RecordId, UserId};
pub use migration::{
    ColumnBuilder, ColumnType, DefaultValue, MigrationBuilder, MigrationSpec, OnDelete, SqlDialect,
    TableBuilder,
};
pub use secret::{SecretBytes, ct_eq};
pub use version::{VersionInfo, version_info};
