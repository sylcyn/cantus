# Cantus (`syl-cantus-rs`)

A zero-knowledge, local-first identity, encryption, policy, audit, and synchronization toolkit for sovereign applications.

## Design Goals

* **Hostile-Cloud Security:** Assumes cloud hosts, hypervisors, VMs, and networks can be inspected at any time. All user data, metadata, and keys stay client-side; servers operate strictly as blind encrypted relays, and passwords are protected against both wire eavesdropping and offline database-dump cracking via `OPAQUE` (modeled on RFC 9807 over `BLAKE3` with client-enforced `Argon2Params::MIN_PRODUCTION` defaults).
* **Offline-First & Multi-App Ready:** Works standalone with embedded SQLite, across multiple apps on one device via a per-app isolated local IPC daemon, over direct offline LAN P2P, or through a self-hosted `cantus-echo` node.
* **Zero Bloat & Sans-I/O Core:** Core libraries are pure synchronous state machines with zero async runtime, ORM, or serialization-framework bloat and **0 duplicate crate versions**, producing a single unified native FFI binary for `.NET`, Python, Go, Java, and TypeScript.
* **Fluent Ergonomics & Pure-Rust Migrations:** Dialect-aware `MigrationSpec`s (`cantus-tonic::migration`), shared SQLite handles (`SharedSqliteConnection`), global soft-delete filtering (`RecordFilter`), and fluent builders across server, transport, logging, and federation components.

## Domain Model

`Opus` (Organization) -> `Octave` (Tenant / Location) -> `Group` -> `User`

Single-`Opus` and single-`Octave` workspaces are assumed by default (`OpusId::DEFAULT`, `OctaveId::DEFAULT`) and expand seamlessly to multi-organization / multi-location deployments without schema migrations.

## Workspace Crates

| Crate | Purpose |
| :--- | :--- |
| `cantus-tonic` | Zero-dependency typed IDs, Hybrid Logical Clock (`Hlc`), canonical binary codec, zeroizing `SecretBytes` (with opt-in `os-mlock` RAM page locking via `VirtualLock`/`mlock`), atomic symlink-safe owner-only OS file & Windows SID DACL helpers (`os_security`), 4-part compile-time `VersionInfo`, `RecordFilter`, and pure-Rust dialect migrations. |
| `cantus-fermata` | End-to-end encrypted `Vault` (`0x01`) and hardened Hybrid PQ forward-secret `Stream` (`0x02`) envelopes (per-message `Ed25519` sender signatures, unique-leaf/grant commit validation, per-sender + global skipped-key caps, `XChaCha20-Poly1305` + `X25519 + ML-KEM-768` + `BLAKE3` + `Argon2id`), `OPAQUE` modeled on RFC 9807 over `BLAKE3` (default `MIN_PRODUCTION` KDF floor, sealed login state, work-matched fake-KE2 anti-enumeration), Recovery Kits & hyphenated recovery codes, and mutually authenticated `channel`. |
| `cantus-clef` | Three-mode zero-knowledge identity & auth library (`OPAQUE` password auth with sealed challenges, per-user caps/expiry purge, and lockout-preserving dual-key rate limiting, RFC 6238 TOTP + single-use recovery codes, Passkey PRF, future-`iat` + optional V2 `audience` tokens, pinned Admin-signed roster replay, Mode 2 cross-process OS IPC daemon over `0600` Unix Domain Sockets & owner-only SID DACL Windows Named Pipes with per-app token isolation/revocation & server-side clock, optional Octave Admin Escrow, SQLite adapter, and optional `federation` feature for OIDC + SAML 2.0 + SCIM 2.0). |
| `cantus-keysig` | Strictly optional offline in-memory RBAC / ABAC / ReBAC policy evaluation engine with explicit-deny precedence and cycle-safe graph traversal. |
| `cantus-cadence` | Offline-first field & RGA collaborative `TextCrdt` engine, Epoch Keyring (`add_historical_key` local-only default, `add_historical_key_with_cutoff`, `rekey_local_snapshots`), causal `PreserveConflicts` ancestry, `cantus_entity!` typed collections with hierarchical Myers LCS `[collab]` diffing, fluent query builders, atomic `UnitOfWork`, per-Octave non-evicting remote op quarantine (`4,096` cap, 7-day default TTL, `QuarantineFull`) + permanent junk rejection (`rejected_ops`), byte-budgeted push chunking, v1/v2 backward compatibility, device-local $O(1)$ equality + full-text search indexes, framed streaming `OctaveArchive` backup/restore + JSON escape hatch + `GfsRetentionPolicy`, two-stage Trash/Shred with fail-closed `PRAGMA secure_delete = ON`, AAD-bound `is_shred` purge anchors, atomic quarantine purge & exponential-backoff blind-relay op purges, ephemeral presence, write-once chunked blobs, and `lan-p2p`. |
| `cantus-score` | Strictly optional tamper-evident cryptographic audit log (`ScoreLogger::builder()`, `ScoreRegistry`, `AuditTrace`, `TraceContext`, `TraceSummary`, `AuditQuery`) with pluggable sync/async sinks (`Memory`, `SQLite` with canonical checksummed `_cantus_migrations` + fail-closed `PRAGMA secure_delete = ON`, `Console`, owner-only `FileColdBundleStore`), structured `PartialWrite` fan-out reporting with exact `failed_sink_indices`, encrypted-by-default (`Fermata`) correlated traces & nested spans with automatic `.started`/`.completed`/`.failed` bookends (or opt-in plaintext mode), offline chain/rollback verification, and chain-verified `Hot -> Cold Bundles -> Hard Expiry` compaction. |
| `cantus-ffi` | Unified native (`cantus_ffi.dll` / `.so` / `.dylib`) and WebAssembly (`cantus_ffi.wasm`) C-ABI binary trapping secrets behind opaque `u64` handles in an `Arc`-backed `RwLock<BTreeMap>` arena (releasing the global lock before crypto/I/O, with fail-closed poisoned stateful handles), live revocation-checked `cantus_clef_verify_token`, full-capacity buffer zeroing, opt-in `fast-test-kdf` feature gate (OFF by default), and secure defaults across `Fermata`, `Clef`, `Keysig`, `Cadence`, Mode 2 IPC, and `EchoServer`/`EchoClient`, with `include/cantus.h`. |
| `cantus-echo` | Standalone executable and library (`EchoServer::builder()`, `EchoClient::builder()`, `EchoConfig`, `EchoKeyBundle`) hosting persistent keys (optional passphrase sealing + unsealed startup warning), zero-dependency `cantus-echo.toml` configuration, invite-only default blind registration (`RegistrationPolicy::InviteOnly` with single-use invites + `OpenIsolatedOpus` opt-in), server-clock-enforced `"cantus-echo"` audience-checked blind Mode 3 `Clef` OPAQUE/Passkey/verified-by-default-roster RPCs with per-IP connection caps, idle deadlines, and peer-IP throttling, live `WatchOctave` push wake-ups, bounded ephemeral presence queues, and persistent SQLite `Cadence` relay (`PRAGMA secure_delete = ON`, write-once blobs, and shred-anchor verified `PurgeRecordOps`) over `cantus-fermata::channel`. |

## Multi-Language Bindings

All five host-language bindings load the single `cantus-ffi` native or WebAssembly binary and support deterministic handle zeroization when closed/disposed (`SafeHandle`/`IDisposable` in .NET, context managers/`__del__` in Python, `Close()` in Go, `AutoCloseable` in Java, `dispose()` in TypeScript):

| Language | Path | Verified Toolchain (Manifest Minimum) |
| :--- | :--- | :--- |
| **Rust** | `crates/*` | `rustc 1.100.1+` (Edition 2024) |
| **.NET** | `bindings/dotnet/Cantus` | `.NET 11` (`net11.0`) |
| **Python** | `bindings/python/cantus` | `Python 3.15` (`>=3.10`, `ctypes`) |
| **Go** | `bindings/go` | `Go 1.27` (`go 1.22+`, Windows cgo-free + Linux/macOS cgo) |
| **Java** | `bindings/java/cantus` | `OpenJDK 25 LTS` (FFM API) |
| **TypeScript** | `bindings/typescript` | `TypeScript 7` / `Node 26 LTS` (`node >=22`, live `cantus_ffi.wasm`) |

## Standalone Echo CLI

```bash
# Show four-part version and commit metadata
cargo run -p cantus-echo -- --version

# Generate a starter cantus-echo.toml configuration
cargo run -p cantus-echo -- init-config --out cantus-echo.toml

# Run encrypted-by-default blind broker with persistent sealed keys & TOML config
CANTUS_KEY_PASSPHRASE="change-me" cargo run -p cantus-echo -- serve \
  --config cantus-echo.toml \
  --key-passphrase-env CANTUS_KEY_PASSPHRASE

# Inspect pure-Rust migration status (read-only)
cargo run -p cantus-echo -- migrate-status --db cantus-echo.db
```

## Minimal Terminal Examples

Self-contained one-shot Rust blueprints covering every core capability:

```bash
cargo run -p cantus-fermata --example vault_and_recovery
cargo run -p cantus-fermata --example pq_stream_chat
cargo run -p cantus-clef --features sqlite --example mode2_multi_app_ipc
cargo run -p cantus-cadence --example offline_collab_notes
cargo run -p cantus-cadence --example typed_entities_and_queries
cargo run -p cantus-cadence --example search_backup_and_gfs
cargo run -p cantus-cadence --features lan-p2p --example lan_p2p_sync
cargo run -p cantus-keysig --example dynamic_policy_gate
cargo run -p cantus-score --example audit_logging_and_retention
cargo run -p cantus-echo --example full_stack_echo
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

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
