//! `cantus-ffi` — Unified native binary boundary for `.NET`, TypeScript, Python, Go, and Java 22+ FFM.
//!
//! Long-lived keys stay inside Rust zeroizing memory behind opaque numeric handles. Values the
//! caller asks for (decrypted plaintext, recovery kits, IPC controller descriptors) are copied out
//! into caller-freed buffers that `cantus_buffer_free` zeroes. Page locking of Rust-held secrets is
//! opt-in via the `os-mlock` feature.

pub mod arena;
pub mod c_api;
pub mod c_api_ext;
#[cfg(not(target_arch = "wasm32"))]
pub mod c_api_net;
#[cfg(target_arch = "wasm32")]
pub mod wasm_rng;

use cantus_tonic::VersionInfo;

pub use c_api::{CantusBuffer, CantusStatus};

/// Returns the ABI protocol version exposed by the compiled native library.
pub const fn abi_version() -> u32 {
    1
}

/// Returns the compile-time `SemVer`, four-part build number, and git commit metadata.
pub const fn version_info() -> VersionInfo {
    cantus_tonic::version_info()
}

/// Returns the Fermata envelope format version compiled into this binary.
pub const fn fermata_envelope_version() -> u8 {
    cantus_fermata::ENVELOPE_VERSION
}

/// Returns the default `Clef` deployment mode.
pub const fn default_clef_mode() -> cantus_clef::ClefMode {
    cantus_clef::ClefMode::Embedded
}

/// Returns the default deny decision for `Keysig`.
pub const fn default_keysig_decision() -> cantus_keysig::Decision {
    cantus_keysig::Decision::Deny
}

/// Returns the durable sync channel identifier for `Cadence`.
pub const fn cadence_durable_channel() -> cantus_cadence::SyncChannel {
    cantus_cadence::SyncChannel::DurableOps
}
