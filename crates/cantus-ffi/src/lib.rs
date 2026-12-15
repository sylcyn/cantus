//! `cantus-ffi` — Unified native binary boundary for .NET, TypeScript, Python, Go, and Java.
//!
//! All secret key material remains inside Rust locked memory behind opaque numeric handles.

use cantus_core::VersionInfo;

/// Returns the ABI protocol version exposed by the compiled native library.
pub const fn abi_version() -> u32 {
    1
}

/// Returns the compile-time `SemVer`, four-part build number, and git commit metadata.
pub const fn version_info() -> VersionInfo {
    cantus_core::version_info()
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
