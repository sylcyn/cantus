//! Single-user, local application facade. Memory is the default. Enable `sqlite`
//! to persist a workspace. Creation is explicit and never replaces an existing store.
//! Local lock ends access through this session. Callers retain any data they copied out.
mod app;
mod config;
mod error;
mod session;
#[cfg(feature = "sqlite")]
mod sqlite;

pub use app::{App, MemoryStore};
pub use cantus_cadence::{ConflictPolicy, DeviceId, FieldValue, OctaveId, OpusId, RecordId};
pub use cantus_tonic::UserId;
pub use config::{Cantus, Capabilities, Config, Credentials, Storage};
pub use error::Error;
pub use session::Session;
