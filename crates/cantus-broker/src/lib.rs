//! `cantus-broker` — Standalone zero-knowledge `Clef` identity node and blind `Cadence` relay.
//!
//! Uses fluent builders ([`BrokerServer::builder`] and [`BrokerClient::builder`])
//! over standard `std::net` TCP streams encrypted by `cantus-fermata::channel` with zero external
//! async runtimes or TLS certificate setup required.

pub mod client;
pub mod config;
pub mod error;
pub mod protocol;
pub mod server;
pub mod storage;

pub use client::{BrokerClient, BrokerClientBuilder, BrokerWatcher};
pub use config::{BrokerConfig, BrokerKeyBundle, PasswordPolicyPreset, RegistrationPolicy};
pub use error::BrokerError;
pub use protocol::{
    BrokerRequest, BrokerResponse, BrokerServerInfo, OctaveWatchEvent, TransportSecurity,
};
pub use server::{
    BROKER_CHANNEL_PROLOGUE, BrokerServer, BrokerServerBuilder, BrokerShutdownHandle,
};
pub use storage::{BROKER_MIGRATION_COMPONENT, BROKER_MIGRATIONS, BrokerRelayStore};
