# Cantus Architecture Blueprint (`syl-cantus-rs`)

**Category:** Zero-knowledge, local-first identity, encryption, policy, audit, and sync foundation for sovereign applications.  
**Primary Repository:** `syl-cantus-rs` (Rust Cargo Workspace)  
**Package Prefix:** `cantus-*` (Rust) · `Cantus` (.NET) · `cantus` (Python / Go) · `@cantus/sdk` (TypeScript) · `dev.cantus:cantus` (Java)

---

## 1. Core Vision & Domain Model

Cantus is a reusable, memory-optimized security and synchronization skeleton designed to power offline-ready applications for both **homes** and **companies** (e.g., To-do, Contacts, Documents, Finance, Inventory) without sacrificing data sovereignty or multi-app interoperability.

### Domain Hierarchy
Universal concepts stay grounded (`User`, `Group`), while structural boundaries use classical notation terminology to eliminate multi-tenancy ambiguity:

* **`Opus`** *(Organization)* — Top-level sovereignty unit (a family household or a company). Implicitly single-`Opus` by default; multi-`Opus` ready from day one with zero schema migrations.
* **`Octave`** *(Tenant / Location)* — A distinct branch, home location, or isolated division inside an `Opus`. Every record, token, and key hierarchy carries both `opus_id` and `octave_id` from day one (hidden in UI when count == 1).
* **`Group`** — Collection of users within an `Opus`/`Octave` used for coarse authorization and shared encryption keys.
* **`User`** — Authenticated identity with minimal hardcoded fields and an extensible typed attribute bag (making `email`, `phone`, etc. optional).

---

## 2. Threat Model: Hostile Cloud / Untrusted VM

**Assumed Adversary:** Cloud providers, hypervisors, network operators, or attackers who can snapshot server VM RAM, disk, and network traffic at any time for automated harvesting or targeted inspection.

### Non-Negotiable Security Invariants
1. **Zero Plaintext in Server RAM:** All user data encryption and decryption occur exclusively on client devices via `cantus-fermata`. Server-side encryption at rest (KMS/TDE) is never relied upon for confidentiality.
2. **Passwords Never Cross the Wire & Resist Offline DB-Dump Cracking:** Password authentication uses an **RFC 9807-aligned `OPAQUE`** protocol (`Ristretto255-OPRF + Argon2id + 3DH` mutual AKE) alongside **Passkeys (WebAuthn + PRF)**. The server's `OpaqueServerSetup` (`oprf_seed` + static `X25519` AKE keypair) is stored in a sealed `BrokerKeyBundle` strictly separate from SQLite user tables, so a database dump alone cannot mount offline dictionary attacks, and unknown or disabled accounts receive indistinguishable fake `KE2` responses.
3. **Metadata Minimization:** On untrusted servers, every `Opus`, `Octave`, `Group`, and `Record` is stored as an opaque random 128-bit ID, and `Cadence` `OpId`s are keyed to the group `EpochKey` (`BLAKE3` keyed hash) so relays cannot correlate low-entropy mutations. Human-readable names, user attributes, and filenames live inside encrypted `Fermata` envelopes padded into fixed size buckets (`Bucket256`, `Bucket4K`, `Bucket64K`).
4. **Defense Against Active Server Tampering & Multi-Tenant Abuse:**
   * Every `Fermata` AEAD operation binds `(opus_id, octave_id, record_id, version)` plus the canonical header as **Associated Data (AAD)** to prevent ciphertext swapping and rollback attacks.
   * Group rosters and key epochs are **client-signed by Admin `Ed25519` keys** in an append-only `BLAKE3` hash chain. Both server and clients derive authoritative `(current_epoch, members, head_seq, head_hash)` strictly by replaying the signed chain (`replay_and_verify_roster`), rejecting admin-key swaps and tail-truncation rollbacks.
   * Every `cantus-broker` relay, watch, presence, and roster RPC is **session-authorized by default**: callers must hold a verified, non-revoked `IdentityToken` scoped to the exact target `(OpusId, OctaveId)`.
5. **Post-Quantum Harvest Protection:** `Fermata` envelopes are algorithm-agile and support **hybrid PQ key exchange (`X25519 + ML-KEM-768`)** across both `Vault` (`0x01`) and `Stream` (`0x02`) modes.
6. **Client Code Trust:** Prefer signed native client binaries (desktop/mobile/CLI) over dynamically served untrusted web JS. Any browser client is treated as a lower-trust delivery tier unless code-verified.

---

## 3. Workspace Layout & Crate Architecture

All core libraries live in **one Cargo Workspace monorepo** (`syl-cantus-rs`) to guarantee atomic protocol evolution, a single `Cargo.lock`, unified `cargo-deny` auditing (`0` duplicate crate versions), and one FFI cross-compilation pipeline. Future products live in their own repositories and consume only the crates/packages they need.

```text
syl-cantus-rs/
├── Cargo.toml                  # Workspace root & shared dependency versions
├── deny.toml                   # Strict dependency & license budget gate (Apache-2.0)
├── crates/
│   ├── cantus-core/            # Zero-dep IDs, HLC clock, canonical codec, SecretBytes, migrations
│   ├── cantus-fermata/         # E2EE Vault (0x01) + PQ Stream (0x02), OPAQUE, channel, RecoveryKit
│   ├── cantus-clef/            # 3-mode identity (Embedded / Per-App IPC / Network) + federation
│   ├── cantus-keysig/          # Strictly optional offline in-memory RBAC / ABAC / ReBAC engine
│   ├── cantus-cadence/         # Offline-first Field + Text CRDT sync, queries, archives, lan-p2p
│   ├── cantus-score/           # Strictly optional tamper-evident encrypted audit log & retention
│   ├── cantus-ffi/             # Unified thin C-ABI facade (cantus_ffi.dll/.so/.dylib/.wasm)
│   └── cantus-broker/          # Standalone binary & library: Clef Auth Node + Blind Cadence Relay
└── bindings/
    ├── dotnet/Cantus/          # .NET 11 P/Invoke + SafeHandle wrappers
    ├── python/cantus/          # Python 3.15 ctypes package
    ├── go/                     # Go 1.27 module (cgo-free Windows + cgo Unix)
    ├── java/cantus/            # OpenJDK 25 LTS FFM API bindings
    └── typescript/             # TypeScript 7 / Node 26 LTS live WebAssembly SDK
```

### Sans-I/O Core Rule
Core state machines (`cantus-core`, `cantus-fermata`, `cantus-clef`, `cantus-keysig`, `cantus-cadence`, `cantus-score`) contain **zero** async runtime (`tokio`), HTTP client, or heavy ORM dependencies and compile cleanly to `wasm32-unknown-unknown`. Networking and OS-native transport live strictly in `cantus-broker`, `cantus-clef`'s non-WASM Mode 2 IPC module, and `cantus-cadence`'s optional `lan-p2p` feature.

---

## 4. Component Specifications

### 4.1 `cantus-core` — Foundations & Hardened Memory
* **Identifiers:** Strictly typed 128-bit IDs (`OpusId`, `OctaveId`, `GroupId`, `UserId`, `DeviceId`, `RecordId`).
* **Secure Memory (`SecretBytes`):** Volatile zeroization on `Drop`, constant-time equality (`ct_eq`), redacted `Debug`/`Display` (`[REDACTED]`), and opt-in OS memory locking (`os-mlock` feature via `mlock` / `VirtualLock`).
* **Canonical Wire Codec:** Deterministic, length-prefixed binary encoder/decoder with strict size and recursion depth limits. All cryptographic signing and hashing operate exclusively on canonical binary bytes—never JSON.
* **Hybrid Logical Clock (`Hlc`):** Combines bounded physical time, monotonic logical counter, and `DeviceId` tie-breaker to prevent client clock skew from breaking sync order.
* **Pure-Rust Migrations & Filters:** Dialect-aware `MigrationBuilder` / `MigrationSpec` (rendering both SQLite and PostgreSQL DDL with checksum verification and `down()` rollback) plus `RecordFilter` (`Active`, `Trashed`, `All`) and 4-part compile-time `VersionInfo`.

### 4.2 `cantus-fermata` — E2EE Envelopes, OPAQUE & Encrypted Channel
* **Isolated Layer 0 Boundary (`fermata::prim`):** Minimal internal primitive boundary (`aead_seal/open`, `hash`, `kdf`, `pwhash`, `sign/verify`, `dh`, `kem_encap/decap`, `oprf_*`) backed by minimal audited crates (`chacha20poly1305`, `x25519-dalek`, `ed25519-dalek`, `curve25519-dalek`, `ml-kem`, `blake3`, `argon2`).
* **Envelope Modes:**
  * **`Vault` (`0x01`, primary):** Per-record 256-bit DEK wrapped for `EpochKey`, `AppKey`, or hybrid PQ (`X25519 + ML-KEM-768`) recipients; bucket-padded `XChaCha20-Poly1305` ciphertext bound to `AAD = (opus_id || octave_id || record_id || version || header)`.
  * **`Stream` (`0x02`):** Continuous Hybrid PQ forward-secret ratcheting group session (`StreamSession`) with symmetric sender/receiver hash ratchets, out-of-order skipped-key windows, replay rejection, and signed Hybrid PQ (`X25519 + ML-KEM-768`) epoch-commit post-compromise recovery (Cantus's native PQ group ratchet; not wire-compatible with RFC 9420 MLS).
* **RFC 9807-Aligned `OPAQUE` (`fermata::opaque`):** `Ristretto255-OPRF + Argon2id` (with client-enforced `Argon2Params::MIN_PRODUCTION` floor) + `3DH` mutual AKE and fake-`KE2` anti-enumeration.
* **Mutually Authenticated `channel` (`fermata::channel`):** Noise-style `X25519` ephemeral DH + `Ed25519` static identity pinning + `XChaCha20-Poly1305` directional frame encryption with automatic nonce limits and zero TLS certificate setup.
* **Key Isolation & Recovery:** HKDF-scoped per-app keys (`UserMasterKey::derive_app_key`), printable grouped **Personal Recovery Kits** (`RecoveryKit`), hyphenated single-use **Recovery Codes** (`RecoveryCode`), and optional **Octave Admin Escrow**.

### 4.3 `cantus-clef` — Three-Mode Identity & Multi-App Sharing
* **Mode 1 — Embedded:** Drop-in app-local SQLite store (`SqliteClefStore`, schema migrations `v1`–`v3`).
* **Mode 2 — Local Broker (`LocalIdentityBroker` / `LocalIpcServer`):** Cross-process local daemon holding the unlocked `UserMasterKey` strictly inside broker RAM and issuing HKDF-isolated `AppKey`s + signed `IdentityToken`s:
  * **Transport:** Mode `0600` Unix Domain Socket on Unix (permission errors fail closed); pinned `Ed25519` Noise loopback TCP (`127.0.0.1:<ephemeral>`) on Windows (with descriptor files stored in user-private directories).
  * **Per-App Least Privilege:** Separate 256-bit bearer tokens via `issue_app_descriptor(app_id)` (`IpcTokenScope::App(app_id)`) vs privileged `IpcTokenScope::Controller`. App tokens can request only their own `app_id` and cannot invoke `lock()`. Token expiration is always enforced against the daemon's server-side wall clock.
* **Mode 3 — Network Node:** Blind registration and auth served by `cantus-broker`.
* **Auth Capabilities:** Password policy engine + RFC 9807 `OPAQUE` login + per-account rate limiting, RFC 6238 TOTP + single-use recovery codes, Passkeys (WebAuthn + PRF with authenticated ownership enforcement), custom encrypted user attributes, stateless session revocation (`min_token_issued_at_ms`), and authoritative signed group roster replay (`replay_and_verify_roster`).
* **Optional Federation (`federation` feature):** Zero-dependency OIDC (PKCE + `EdDSA` JWT), SAML 2.0 (with assertion replay cache), and SCIM 2.0 provisioning gateway.

### 4.4 `cantus-keysig` — Optional Offline Policy Engine
* Depends **only** on `cantus-core`. Simple apps skip `cantus-keysig` and rely directly on `IdentityToken.in_group(...)`.
* Evaluates `(IdentityToken, Action, Resource, Context)` locally and in-memory using dynamic RBAC, ABAC, and cycle-safe ReBAC rules with explicit-deny precedence. Applications synchronizing policies across devices are responsible for signing and distributing policy snapshots inside encrypted envelopes.

### 4.5 `cantus-cadence` — Offline-First Sync, Queries & Hybrid Transport
* **Field-Level & Collaborative Text CRDT:** Per-field `Hlc` timestamps (`LastWriteWins` default; causal-ancestry `PreserveConflicts` opt-in) plus RGA collaborative `TextCrdt` with persistent out-of-order pending queues and minimal diffing on `[collab]` entity saves.
* **Typed Entities, Queries, Search & Backups:** `cantus_entity!` macro with schema-evolution defaults, fluent query builders (`where_*`, `select`, `group_by`, `page`), atomic `UnitOfWork`, device-local $O(1)$ equality + full-text search indexes, framed streaming `OctaveArchive` backup/restore + JSON export + `GfsRetentionPolicy`.
* **Dual-Channel Live Protocol:** Durable persisted CRDT op channel (quarantining corrupt/wrong-epoch remote ops without wedging the sync cursor) + strictly in-memory ephemeral presence channel (live cursors & selections).
* **Two-Stage Deletion & Blind-Relay Op Purge:** Default soft-delete (`Trash`, preserving concurrent offline edits) vs. permanent `shred_record` (local `PRAGMA secure_delete = ON` + automatic `SyncTransport::purge_record_ops` deleting prior historical ciphertexts on the blind relay while retaining the permanent `ShredRecord` tombstone for offline peers).
* **Large Attachments:** Out-of-band chunked, content-addressed (`BLAKE3`) `Fermata` blob store fetched lazily with tamper verification.
* **Transport-Agnostic `SyncTransport` Trait:**
  * **Blind Relay (`BrokerClient`):** Mutually authenticated `cantus-fermata::channel` TCP stream to `cantus-broker` with mandatory key pinning (explicit opt-in for TOFU).
  * **Offline LAN P2P (`LanPeerNode` / `LanPeerTransport`, `lan-p2p` feature):** Direct TCP Noise sync with mandatory peer allow-list plus 50-byte blinded rotating keyed-`BLAKE3` UDP discovery beacons hiding `OpusId` and TCP port.

### 4.6 `cantus-score` — Optional Tamper-Evident Audit Log
* Fluent `ScoreLogger::builder()`, process-wide `ScoreRegistry`, and `AuditQuery`.
* Encrypted-by-default (`Fermata` envelopes) with explicit opt-in plaintext mode, pluggable sync and background async sinks (`Memory`, `SQLite`, `Console`, `FileColdBundleStore`), offline hash-chain + rollback verification, and `Hot -> Cold Bundles -> Hard Expiry` cascading retention compaction.

### 4.7 `cantus-broker` — Standalone Blind Identity & Sync Node
* Single binary (`cantus-broker`) and embeddable Rust library (`BrokerServer::builder()`, `BrokerClient::builder()`).
* Zero-dependency `cantus-broker.toml` configuration and passphrase-sealed `BrokerKeyBundle` v2 persisting `node_identity`, `authority_keypair`, `totp_seal_key`, and off-DB `OpaqueServerSetup` across restarts.
* Default-on per-connection `IdentityToken` + `(OpusId, OctaveId)` authorization with live revocation checks on `Sync`, `WatchOctave`, `RegisterPresencePeer`, `PurgeRecordOps`, and group roster RPCs.
* Shared SQLite connection (`_cantus_migrations` across `"cantus-clef"` and `"cantus-broker"`) with `PRAGMA secure_delete = ON`.

---

## 5. Storage & Multi-Language Packaging Strategy

* **Storage Traits (No Heavy ORM):** Domain traits (`ClefStore`, `CadenceStore`) backed by pure-Rust dialect-aware migrations (`cantus-core::migration::MigrationBuilder`, rendering both SQLite and PostgreSQL DDL), component-namespaced history (`_cantus_migrations(component, version)`), and strict crate table prefixes (`clef_*`, `cadence_*`, `broker_*`, `score_*`). **SQLite** is verified today; the **PostgreSQL** runtime adapter is reserved post-v1.
* **Single Unified Native & WASM Binary (`cantus-ffi`):** One shared library (`cantus_ffi.dll` / `.so` / `.dylib` / `cantus_ffi.wasm`) keeps all secret keys trapped inside Rust behind opaque `u64` handles with zero runtime duplication.

---

## 6. Release & Hardening Milestones

1. **v0.1 – v0.4 (Completed):** Core workspace (`cantus-core`, `cantus-fermata`, `cantus-clef`, `cantus-keysig`, `cantus-cadence`), pure-Rust migrations, unified `cantus-ffi` C-ABI binary, and bindings for `.NET`, Python, Go, Java, and TypeScript.
2. **v1.0 – v1.1 (Completed):** `cantus-fermata::channel` Noise transport, `Stream` (`0x02`) Hybrid PQ ratcheting sessions, live `cantus-broker` TCP server/client + `WatchOctave`, `lan-p2p` blinded discovery & sync, Mode 2 cross-process OS IPC, `federation` (OIDC/SAML/SCIM), and live WASM TypeScript SDK.
3. **v1.2 – v1.3 (Completed):** Typed `cantus_entity!` collections, fluent queries, `UnitOfWork`, full-text search, `OctaveArchive` + `GfsRetentionPolicy`, `cantus-score` tamper-evident audit logging, Apache-2.0 licensing, and standalone CLI examples.
4. **v1.4 Security & Architecture Hardening (Current `nightly`):**
   * `cantus-cadence` `[collab]` minimal RGA diffing, persistent out-of-order `TextCrdt` pending queues, remote op quarantine, keyed `OpId`s, atomic `UnitOfWork` rollback preservation, causal `PreserveConflicts` ancestry, and blind-relay `ShredRecord` op purge (`PRAGMA secure_delete = ON`).
   * Full RFC 9807-aligned `OPAQUE` (`Ristretto255-OPRF + Argon2id + 3DH` + fake-KE2 anti-enumeration) across `cantus-fermata`, `cantus-clef` (SQLite Migration v3), and `cantus-broker` (`BrokerKeyBundle` v2).
   * Fail-closed transport pinning (`BrokerClient` + `LanPeerNode`), per-connection `cantus-broker` RPC session authorization with cross-`Octave` isolation and live revocation enforcement, and authoritative signed roster replay (`replay_and_verify_roster`).
   * Hardened Mode 2 OS IPC with per-app 256-bit bearer token isolation (`IpcTokenScope`), controller-only `lock()`, server-side wall clock, connection caps, and strict Unix `0600` permission propagation.
5. **Reserved Post-1.x Milestone:** Runtime `postgres` storage adapter (dialect SQL already rendered & verified by `MigrationBuilder`).
