# Cantus (`syl-cantus-rs`)

A zero-knowledge, local-first identity, encryption, policy, and synchronization toolkit for sovereign applications.

## Design Goals

* **Hostile-Cloud Security:** Assumes cloud hosts, hypervisors, VMs, and networks can be inspected at any time. All user data, metadata, and keys stay client-side; servers operate strictly as blind encrypted relays.
* **Offline-First & Multi-App Ready:** Works standalone with embedded SQLite, across multiple apps on one device via a local IPC broker, over direct offline LAN P2P, or through a self-hosted `cantus-broker` node.
* **Zero Bloat & Sans-I/O Core:** Core libraries are pure synchronous state machines with zero async runtime, ORM, or serialization-framework bloat and **0 duplicate crate versions**, producing a single unified native FFI binary for `.NET`, Python, Go, Java, and TypeScript.
* **Fluent Ergonomics & Pure-Rust Migrations:** Dialect-aware `MigrationSpec`s (`cantus-core::migration`), shared SQLite handles (`SharedSqliteConnection`), global soft-delete filtering (`RecordFilter`), and fluent builders across server, transport, and federation components.

## Domain Model

`Opus` (Organization) -> `Octave` (Tenant / Location) -> `Group` -> `User`

Single-`Opus` and single-`Octave` workspaces are assumed by default (`OpusId::DEFAULT`, `OctaveId::DEFAULT`) and expand seamlessly to multi-organization / multi-location deployments without schema migrations.

## Workspace Crates

| Crate | Purpose |
| :--- | :--- |
| `cantus-core` | Zero-dependency typed IDs, Hybrid Logical Clock (`Hlc`), canonical binary codec, zeroizing `SecretBytes`, 4-part compile-time `VersionInfo`, `RecordFilter`, and pure-Rust dialect migrations. |
| `cantus-fermata` | End-to-end encrypted `Vault` envelope standard (`XChaCha20-Poly1305` + `X25519 + ML-KEM-768` hybrid PQ KEM + `BLAKE3` + `Argon2id`), reserved `Stream` mode header, Recovery Kits, and mutually authenticated `channel` (Noise-style encrypted transport with zero TLS cert setup). |
| `cantus-clef` | Three-mode zero-knowledge identity & auth library (split-key password auth, RFC 6238 TOTP, Passkey PRF, Admin-signed roster chains, optional Octave Admin Escrow, SQLite adapter, and optional `federation` feature for OIDC + SAML 2.0 + SCIM 2.0). |
| `cantus-keysig` | Strictly optional offline RBAC / ABAC / ReBAC policy evaluation engine with explicit-deny precedence and cycle-safe graph traversal. |
| `cantus-cadence` | Offline-first field CRDT, causal RGA collaborative `TextCrdt`, two-stage Trash/Shred lifecycle, in-memory ephemeral cursor presence, chunked `BLAKE3` attachments, shared canonical wire framing, and optional `lan-p2p` blinded rotating discovery + direct P2P sync. |
| `cantus-ffi` | Unified C-ABI native binary (`cantus_ffi.dll` / `.so` / `.dylib`) trapping secrets behind opaque `u64` handles, with `include/cantus.h`. |
| `cantus-broker` | Standalone executable and library (`BrokerServer::builder()`, `BrokerClient::builder()`) hosting blind `Clef` auth and persistent SQLite `Cadence` relay over `cantus-fermata::channel`. |

## Multi-Language Bindings

All five host-language bindings load the single `cantus-ffi` native binary and enforce deterministic handle zeroization (`SafeHandle`/`IDisposable`, context managers, `Close()`, `AutoCloseable`, `dispose()`):

| Language | Path | Verified Toolchain |
| :--- | :--- | :--- |
| **Rust** | `crates/*` | `rustc 1.100.1+` (Edition 2024) |
| **.NET** | `bindings/dotnet/Cantus` | `.NET 11` |
| **Python** | `bindings/python/cantus` | `Python 3.15` (`ctypes`) |
| **Go** | `bindings/go` | `Go 1.27` (cgo-free) |
| **Java** | `bindings/java/dev/cantus` | `OpenJDK 25 LTS` (FFM API) |
| **TypeScript** | `bindings/typescript` | `TypeScript 7` / `Node 26 LTS` |

## Standalone Broker CLI

```bash
# Show four-part version and commit metadata
cargo run -p cantus-broker -- --version

# Run encrypted-by-default blind broker backed by SQLite
cargo run -p cantus-broker -- serve --bind 127.0.0.1:7443 --db cantus-broker.db

# Inspect pure-Rust migration status (read-only)
cargo run -p cantus-broker -- migrate-status --db cantus-broker.db
```

## Documentation

* [Architecture Blueprint](docs/architecture.md)

## Verification

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features
cargo tree --all-features -d
```
