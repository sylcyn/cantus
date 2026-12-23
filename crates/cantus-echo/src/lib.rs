//! `cantus-echo` — Standalone `Clef` identity node and encrypted `Cadence` relay.
//!
//! Clients encrypt record contents. Echo holds service keys and authentication state and sees
//! workspace, device and record identifiers, timestamps, sizes, sequence numbers and shred flags.
//!
//! Uses fluent builders ([`EchoServer::builder`] and [`EchoClient::builder`])
//! over standard `std::net` TCP streams encrypted by `cantus-fermata::channel` with zero external
//! async runtimes or TLS certificate setup required.

pub mod client;
pub mod config;
pub mod error;
pub mod passkeys;
pub mod protocol;
pub mod recovery;
pub mod server;
pub mod storage;

pub use client::{EchoClient, EchoClientBuilder, EchoWatcher};
pub use config::{EchoConfig, EchoKeyBundle, PasswordPolicyPreset, RegistrationPolicy};
pub use error::EchoError;
pub use protocol::{
    EchoRequest, EchoResponse, EchoServerInfo, OctaveWatchEvent, PasskeyProof, PasskeySummary,
    RecoveryStatus, TransportSecurity,
};
pub use recovery::{EchoKitFile, EchoRecoveryKit, EnrolledUser, KitStore, NewPassword};
pub use server::{ECHO_CHANNEL_PROLOGUE, EchoServer, EchoServerBuilder, EchoShutdownHandle};
pub use storage::{AccountLog, ECHO_MIGRATION_COMPONENT, ECHO_MIGRATIONS, EchoRelayStore};
