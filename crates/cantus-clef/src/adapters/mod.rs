//! Concrete storage, pure-Rust schema migrations, and Mode 2 Local Broker IPC adapters.

pub mod ipc;
pub mod memory;
pub mod migrations;
#[cfg(feature = "sqlite")]
pub mod sqlite;
#[cfg(windows)]
pub(crate) mod win_pipe;
