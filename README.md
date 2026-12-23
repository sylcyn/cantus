# Cantus

Rust libraries for local-first applications with shared identity, encrypted records, offline collaboration and optional self-hosted sync.

**[0.1.0 in development](CHANGELOG.md) · Fresh installs only · C ABI 3**
Start each independent run with a fresh database and keys. Use matching commits across devices. See the [installation and compatibility notes](docs/architecture.md#7-starting-a-fresh-workspace). Contributions are currently closed.

> [!WARNING]
> Cantus has not undergone an independent security audit. Do not use it for production deployments or verification of untrusted code. [Report security issues privately](SECURITY.md).

## Try it locally

Run [Cantus Tasks](examples/tasks/README.md) to see a complete offline CLI built on typed sessions, from workspace creation through trash and restore.

The [local facade example](crates/cantus/examples/local_workspace.rs) saves an encrypted field, locks the single-user session and reopens the workspace.

```sh
cargo run --locked -p cantus --example local_workspace
cargo run --locked -p cantus --features sqlite --example local_workspace -- path/to/new.db
```

Use a new path on a local filesystem that supports hard links for each independent run. A local workspace is one encrypted store and the account that owns it. Creating one returns that account's recovery kit. Save it, since a forgotten password cannot be reset without it. Accounts on an Echo relay use a separate private [recovery file](examples/tasks/README.md#recover-an-echo-account). Reopen the same store to test persistence within a run.

An app that needs no account can use a [vault](examples/tasks/README.md#a-vault-with-no-account) instead. The user's Windows sign-in opens it without a password, and the build leaves out the account crates:

```toml
cantus = { path = "crates/cantus", default-features = false, features = ["windows-protection"] }
```

Use Rust 1.100.1 or newer. The first example merges concurrent edits from two simulated devices in memory. The second demonstrates typed records and queries. Neither requires a running server.

```sh
cargo run --locked -p cantus-cadence --example offline_collab_notes
cargo run --locked -p cantus-cadence --example typed_entities_and_queries
```

## Choose a library

| Crate | Purpose |
| --- | --- |
| [Cantus](crates/cantus) | Application facade for accounts or account-free vaults, with optional Echo sync, local IPC and governance |
| [Tonic](crates/cantus-tonic) | Typed IDs, logical clocks, codecs, secret storage and migrations |
| [Fermata](crates/cantus-fermata) | Encryption, recovery, password protocols and authenticated channels |
| [Clef](crates/cantus-clef) | Local, shared-device and remote identity, sessions and app grants |
| [Keysig](crates/cantus-keysig) | Offline role, attribute and relationship policies |
| [Cadence](crates/cantus-cadence) | Typed collections, collaborative text, search, archives and sync |
| [Score](crates/cantus-score) | Audit events, traces, verification and retention |
| [Echo](crates/cantus-echo) | Self-hosted identity and encrypted sync relay |
| [FFI](crates/cantus-ffi/include/cantus.h) | Native and WebAssembly C ABI with opaque handles |

An `Opus` is an organisation. An `Octave` is a tenant or location within it. The defaults support a single workspace. Applications decide where to enforce Keysig policies and record Score events.

## Sync with Echo

Clients encrypt record contents before sync. Echo holds service keys and authentication state. It sees routing metadata including workspace, device and record identifiers, timestamps, sizes, sequence numbers and shred flags. See the [architecture and threat model](docs/architecture.md) for protocol differences and trust assumptions.

[Cantus Tasks](examples/tasks/README.md#devices-and-sync) shows how to sync two devices on one account and move records between workspaces with encrypted archives.

Run the [full-stack example](crates/cantus-echo/examples/full_stack_echo.rs) to try invite-only registration, a relay restart and a second simulated device. It requires local TCP connections.

```sh
cargo run --locked -p cantus-echo --example full_stack_echo
```

For a persistent relay, set `CANTUS_KEY_PASSPHRASE` in the server environment and review the generated configuration before starting. Startup prints the `client pin` that clients need. Use the configured database path when issuing invites.

```sh
cargo run --locked -p cantus-echo -- init-config --out cantus-echo.toml
cargo run --locked -p cantus-echo -- serve --config cantus-echo.toml --key-passphrase-env CANTUS_KEY_PASSPHRASE
```

## Verify

```sh
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
cargo test --locked --workspace --no-fail-fast
cargo test --locked --workspace --all-features --no-fail-fast
cargo audit --file Cargo.lock
cargo deny --all-features check
```

Live tests require TCP and UDP loopback plus local IPC. The default suite verifies that the FFI rejects test-only password settings. The all-feature suite enables `fast-test-kdf` and skips that check. Run both suites and [verify release builds separately](docs/architecture.md#targets-and-build-profiles).

## License

Copyright 2026 sylcyn. Licensed under the [Apache License 2.0](LICENSE).
