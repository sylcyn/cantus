//! Personal application facade. Memory is the default. Creation is explicit and never
//! replaces an existing store. Local lock ends access through this session. Callers
//! retain any data they copied out.
//!
//! A **workspace** is one app's encrypted store on one device. A local workspace also holds the
//! one user account that owns it, so [`Config::create`] makes both. The [`RecoveryKit`] belongs
//! to that account. With `echo` the account lives on the relay and each device has its own
//! workspace. Its recovery file is a separate [`EchoRecoveryKit`], saved by [`Replica::enroll`]
//! and used by [`Replica::recover_with_kit`].
//!
//! - `passkeys` signs in with passkeys, locally and, with `echo`, to a relay. `windows-passkeys` adds the native prompt.
//! - `sqlite` persists a workspace and adds encrypted record archives.
//! - `echo` signs in to a pinned relay and syncs independent devices.
//! - `ipc` borrows an app-scoped grant from a local identity broker.
//! - `governance` checks a trusted policy and queues audit delivery. Governed sessions
//!   cannot sync.
mod app;
#[cfg(feature = "passkeys")]
pub use app::passkeys::{PasskeyCreation, PasskeyPrompt, PasskeyResponse, SignInMethod};
#[cfg(feature = "passkeys")]
pub use cantus_tonic::SecretBytes as PasskeySecret;
#[cfg(all(windows, feature = "windows-passkeys"))]
mod windows_passkeys;
#[cfg(feature = "governance")]
pub use session::governed::*;
#[cfg(all(windows, feature = "windows-passkeys"))]
pub use windows_passkeys::WindowsPasskeys;
mod config;
mod error;
#[cfg(any(feature = "echo", feature = "ipc"))]
mod replica;
mod session;
#[cfg(any(feature = "echo", feature = "ipc"))]
pub use replica::Replica;
#[cfg(feature = "echo")]
mod remote;
#[cfg(feature = "echo")]
pub use cantus_cadence::SyncSummary;
#[cfg(feature = "ipc")]
pub use cantus_clef::{IpcTokenScope, LocalIpcDescriptor};
#[cfg(feature = "echo")]
pub use cantus_clef::{RecoveryPurpose, RecoveryReceipt, SecurityEvent};
#[cfg(feature = "echo")]
pub use cantus_echo::{EchoKitFile, EchoRecoveryKit, KitStore, RecoveryStatus};
#[cfg(any(feature = "ipc", feature = "echo"))]
pub use cantus_fermata::VerifyingKey;
#[cfg(all(feature = "echo", feature = "passkeys"))]
pub use remote::passkeys::Approval;
#[cfg(feature = "echo")]
pub use remote::{EchoTarget, Enrolled};
#[cfg(feature = "sqlite")]
pub use session::recovery::{MAX_ARCHIVE_BYTES, Protection};
#[cfg(feature = "sqlite")]
mod sqlite;

pub use app::{App, MemoryStore};
pub use cantus_cadence::{CantusEntity, IntoFieldValue, cantus_entity};
pub use cantus_cadence::{ConflictPolicy, DeviceId, FieldValue, OctaveId, OpusId, RecordId};
pub use cantus_cadence::{EntitySchema, SchemaBuilder, SchemaError, SchemaIssue};
pub use cantus_tonic::UserId;
pub use config::{
    Cantus, Capabilities, Config, Credentials, Feature, RecoveryKit, RecoveryKitFile, Storage,
};
pub use error::Error;
pub use session::status::{Metric, Status, SyncAttempt};
pub use session::watch::{Watch, WatchPlan, WatchUpdate};
pub use session::{AuditStatus, CommitReceipt, Query, Session, SessionProfile};

/// Generate a random ID for a new entity without opening a workspace.
pub fn new_record_id() -> Result<RecordId, Error> {
    Ok(RecordId::from_bytes(cantus_fermata::random_array()?))
}
