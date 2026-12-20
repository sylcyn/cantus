//! `cantus-tonic` — Zero-dependency foundational types for the Cantus toolkit.
//!
//! Includes:
//! * Strongly-typed 128-bit domain identifiers (`OpusId`, `OctaveId`, `GroupId`, `UserId`, `DeviceId`, `RecordId`, `TraceId`, `SpanId`).
//! * Hardened zeroize-on-drop byte buffers (`SecretBytes`) with constant-time comparison and redacted formatting.
//! * Bounded-drift Hybrid Logical Clocks (`Hlc`) for deterministic CRDT ordering.
//! * Deterministic canonical binary wire encoding/decoding (`codec`) suitable for signing and hashing.

pub mod codec;
pub mod error;
pub mod hlc;
pub mod id;
pub mod migration;
#[cfg(not(target_arch = "wasm32"))]
pub mod os_security;
pub mod query;
pub mod secret;
pub mod version;

pub use error::TonicError;
pub use hlc::Hlc;
pub use id::{DeviceId, GroupId, OctaveId, OpusId, RecordId, SpanId, TraceId, UserId};
pub use migration::{
    ColumnBuilder, ColumnSnapshot, ColumnType, DefaultValue, IndexSnapshot, MigrationBuilder,
    MigrationReport, MigrationSpec, MigrationStatus, OnDelete, SchemaSnapshot, SqlDialect,
    TableBuilder, TableSnapshot,
};
pub use query::RecordFilter;
pub use secret::{SecretBytes, ct_eq};
pub use version::{VersionInfo, version_info};
