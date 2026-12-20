//! `cantus-echo` — Standalone zero-knowledge `Clef` identity node and blind `Cadence` relay.
//!
//! Uses fluent builders ([`EchoServer::builder`] and [`EchoClient::builder`])
//! over standard `std::net` TCP streams encrypted by `cantus-fermata::channel` with zero external
//! async runtimes or TLS certificate setup required.

pub mod client;
pub mod config;
pub mod error;
pub mod protocol;
pub mod server;
pub mod storage;

pub use client::{EchoClient, EchoClientBuilder, EchoWatcher};
pub use config::{EchoConfig, EchoKeyBundle, PasswordPolicyPreset, RegistrationPolicy};
pub use error::EchoError;
pub use protocol::{
    EchoRequest, EchoResponse, EchoServerInfo, OctaveWatchEvent, TransportSecurity,
};
pub use server::{ECHO_CHANNEL_PROLOGUE, EchoServer, EchoServerBuilder, EchoShutdownHandle};
pub use storage::{ECHO_MIGRATION_COMPONENT, ECHO_MIGRATIONS, EchoRelayStore};
