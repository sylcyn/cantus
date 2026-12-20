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
2. **Passwords Never Cross the Wire & Resist Offline DB-Dump Cracking:** Password authentication uses an **`OPAQUE` protocol modeled on RFC 9807** (`Ristretto255-OPRF + Argon2id + 3DH` mutual AKE over `BLAKE3`, not wire-interoperable with RFC 9807 `SHA-512`/`HKDF` test vectors) alongside **Passkeys (WebAuthn + PRF)**. Both raw `cantus-fermata` and `cantus-clef` enforce `Argon2Params::MIN_PRODUCTION` (19 MiB) by default on registration and login; the server's `OpaqueServerSetup` (`oprf_seed` + static `X25519` AKE keypair) is stored in a `BrokerKeyBundle` strictly separate from SQLite user tables (passphrase-sealed via `cantus-broker seal-keys`, or an owner-only unsealed `.keys` sidecar in `cantus-ffi`) so a DB dump alone cannot mount offline dictionary attacks; in-flight `KE2 -> KE3` challenge state is `XChaCha20-Poly1305`-sealed under `oprf_seed` (never storing plaintext `session_key` or `is_fake` in SQLite) with indexed expiry purging and per-pair/per-client/global caps; and unknown or disabled accounts execute work-matched fake `KE2` responses.
3. **Metadata Minimization:** On untrusted servers, every `Opus`, `Octave`, `Group`, and `Record` is stored as an opaque random 128-bit ID, and `Cadence` `OpId`s are keyed to the group `EpochKey` (`BLAKE3` keyed hash) so relays cannot correlate low-entropy mutations (with read-only v1 unkeyed-`OpId` compatibility). Human-readable names, user attributes, and filenames live inside encrypted `Fermata` envelopes padded into fixed size buckets (`Exact`, `Bucket256`, `Bucket4K`).
4. **Defense Against Active Server Tampering & Explicit Mode 3 Trust Boundaries:**
   * **Routing vs. Data/Membership Authority:** In Mode 3, `cantus-broker` holds `authority_keypair` solely to mint and check short-lived audience-bound (`"cantus-broker"`) `IdentityToken`s for relay routing and RPC access control. Data confidentiality (`UserMasterKey`, `AppKey`, `EpochKey`) and authoritative group membership remain strictly client-side; even a compromised broker cannot decrypt user records or forge group rosters.
   * Every `Fermata` AEAD operation binds `(opus_id, octave_id, record_id, version)` plus the canonical header as **Associated Data (AAD)** to prevent ciphertext swapping and metadata tampering (preventing state rollback additionally relies on trusted monotonic version sources such as `Hlc` and signed hash chains).
   * Group rosters and key epochs are **client-signed by Admin `Ed25519` keys** in an append-only `BLAKE3` hash chain. Both server and clients derive authoritative `(current_epoch, members, head_seq, head_hash)` strictly by replaying the signed chain (`replay_and_verify_roster_pinned` / verified-by-default `BrokerClient::list_group_roster`), pinning the admin key and prior head hash to reject admin-key swaps, forks, and tail-truncation rollbacks.
   * Every `cantus-broker` relay, watch, presence, purge, and roster RPC is **session-authorized by default** against the broker's own server-side wall clock (never client-supplied timestamps), re-checking audience (`"cantus-broker"`), expiration, future-`iat` skew bounds, and live revocation on every authorized request. Blind `PurgeRecordOps` intentionally remains blind (the server verifies `keep_op_id` existence and deletes `server_seq < keep_seq` without decrypting op bodies to inspect `ShredRecord`).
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
* **Secure Memory (`SecretBytes`) & OS File Security (`os_security`):** Volatile zeroization on `Drop`, constant-time equality (`ct_eq`), redacted `Debug`/`Display` (`[REDACTED]`), opt-in OS memory locking (`os-mlock` feature via `mlock` / `VirtualLock`), and atomic symlink-safe owner-only file writes (`write_owner_only_file`: `0700` parent dirs + unique `O_CREAT | O_EXCL` `0600` temp file + fsync + atomic rename + parent-dir fsync on Unix; `CREATE_NEW | FILE_FLAG_OPEN_REPARSE_POINT` with explicit `O:<USER_SID>` owner + Protected SID DACL + `FlushFileBuffers` + `MoveFileExW` on Windows; fail-closed `ErrorKind::Unsupported` on other targets).
* **Canonical Wire Codec:** Deterministic, length-prefixed binary encoder/decoder with strict size and recursion depth limits. All cryptographic signing and hashing operate exclusively on canonical binary bytes—never JSON.
* **Hybrid Logical Clock (`Hlc`):** Combines bounded physical time, monotonic logical counter, and `DeviceId` tie-breaker to prevent client clock skew from breaking sync order.
* **Pure-Rust Migrations & Filters:** Dialect-aware `MigrationBuilder` / `MigrationSpec` (rendering both SQLite and PostgreSQL DDL with checksum verification and `down()` rollback) plus `RecordFilter` (`Active`, `Trashed`, `All`) and 4-part compile-time `VersionInfo`.

### 4.2 `cantus-fermata` — E2EE Envelopes, OPAQUE & Encrypted Channel
* **Isolated Layer 0 Boundary (`fermata::prim`):** Minimal internal primitive boundary (`aead_seal/open`, `hash`, `kdf`, `pwhash`, `sign/verify`, `dh`, `kem_encap/decap`, `oprf_*`) backed by minimal audited crates (`chacha20poly1305`, `x25519-dalek`, `ed25519-dalek`, `curve25519-dalek`, `ml-kem`, `blake3`, `argon2`).
* **Envelope Modes:**
  * **`Vault` (`0x01`, primary):** Per-record 256-bit DEK wrapped for `EpochKey`, `AppKey`, or hybrid PQ (`X25519 + ML-KEM-768`) recipients; bucket-padded `XChaCha20-Poly1305` ciphertext bound to `AAD = (opus_id || octave_id || record_id || version || header)`.
  * **`Stream` (`0x02`):** Continuous Hybrid PQ forward-secret ratcheting group session (`StreamSession`) with per-message `Ed25519` sender signatures verified prior to ratchet advancement, strict unique-leaf, unique-signing-key & exact 1-to-1 roster-vs-grant validation on every commit path, admin-leaf-pinned commit authorization (`pinned_admin_key` on `join_from_commit`), immediate `epoch_secret` zeroization after epoch installation, symmetric sender/receiver hash ratchets with both per-sender and single-pass global (`4,096`) FIFO skipped-key eviction caps, replay rejection, and signed Hybrid PQ (`X25519 + ML-KEM-768`) epoch-commit post-compromise recovery (Cantus's native PQ group ratchet; not wire-compatible with RFC 9420 MLS).
* **`OPAQUE` Modeled on RFC 9807 (`fermata::opaque`):** `Ristretto255-OPRF + Argon2id` (OWASP 19 MiB `Argon2Params::MIN_PRODUCTION` enforced by default on raw registration and login) + `3DH` mutual AKE over `BLAKE3` (`cantus-clef-opaque-v1` domain separation, returning mutual `session_key`), redacted `Debug` + zeroizing `Drop` + `XChaCha20-Poly1305`-sealed server login state (`seal_login_state` / `open_login_state`) with error-path key zeroization, and work-matched fake-`KE2` anti-enumeration.
* **Mutually Authenticated `channel` (`fermata::channel`):** Noise-style `X25519` ephemeral DH + `Ed25519` static identity pinning + `XChaCha20-Poly1305` directional frame encryption with automatic nonce limits and zero TLS certificate setup.
* **Key Isolation & Recovery:** HKDF-scoped per-app keys (`UserMasterKey::derive_app_key`), printable grouped **Personal Recovery Kits** (`RecoveryKit`), hyphenated single-use **Recovery Codes** (`RecoveryCode`), and optional **Octave Admin Escrow**.

### 4.3 `cantus-clef` — Three-Mode Identity & Multi-App Sharing
* **Mode 1 — Embedded:** Drop-in app-local SQLite store (`SqliteClefStore`, schema migrations `v1`–`v4`, fail-closed `PRAGMA secure_delete = ON`).
* **Mode 2 — Local Broker (`LocalIdentityBroker` / `LocalIpcServer`):** Cross-process local daemon holding the unlocked `UserMasterKey` strictly inside broker RAM and issuing HKDF-isolated `AppKey`s + signed `IdentityToken`s:
  * **Transport:** Mode `0600` Unix Domain Socket on Unix (permission errors fail closed) and local Windows Named Pipe (`\\.\pipe\cantus-clef-<hex>`) on Windows created with `FILE_FLAG_FIRST_PIPE_INSTANCE`, `PIPE_REJECT_REMOTE_CLIENTS`, overlapped `io_timeout` / clean `SetEvent` shutdown, `SECURITY_IDENTIFICATION` client impersonation protection, and a Protected Owner-Only SID DACL (`D:P(A;;GA;;;<USER_SID>)`) — always layered with a pinned `Ed25519` `cantus-fermata::channel` Noise session and atomic symlink-safe owner-only descriptor files (`0600` on Unix; Protected Owner-Only NTFS DACL on Windows).
  * **Per-App Least Privilege & OS Trust Boundary:** Separate 256-bit bearer tokens via `issue_app_descriptor(app_id)` / `revoke_app_token(app_id)` (`IpcTokenScope::App(app_id)`) vs privileged `IpcTokenScope::Controller`. App tokens can request only their own `app_id` and cannot invoke `lock()`. Token expiration is always enforced against the daemon's server-side wall clock. **Trust boundary note:** OS file/pipe ACLs enforce isolation strictly across **different OS user accounts**; unsandboxed processes running under the **same** OS user share one OS trust boundary and can read descriptor files owned by that user (use OS sandboxes such as Windows `AppContainers`, macOS App Sandbox, Linux containers/namespaces, dedicated service accounts, or in-memory inherited descriptors when stronger same-user process isolation is required).
* **Mode 3 — Network Node:** Blind registration and auth served by `cantus-broker`.
* **Auth Capabilities:** Password policy engine + `OPAQUE` password auth (OWASP 19 MiB `MIN_PRODUCTION` KDF floor, sealed challenge state, indexed expired-challenge purge on insert, per-`(user, client_tag)` eviction of `16`, and fail-closed global cap of `16,384` with work-matched stored fake challenges across Opus Octaves) + multi-bucket fail-closed rate limiting (per-`(user, peer)`, per-peer, aggregate per-account ceiling, and per-peer unauthenticated login-begin budgets), RFC 6238 TOTP + single-use recovery codes, peer-throttled Passkeys (WebAuthn + PRF with authenticated ownership enforcement), custom encrypted user attributes, stateless session revocation (`min_token_issued_at_ms`), future-`iat` skew validation + optional V2 `audience` binding (`IdentityToken::verify_audience`), and pinned Admin-signed group roster replay (`replay_and_verify_roster_pinned`).
* **Optional Federation (`federation` feature):** Zero-dependency OIDC (PKCE + `EdDSA` JWT), SAML 2.0 (with assertion replay cache), and SCIM 2.0 provisioning gateway.

### 4.4 `cantus-keysig` — Optional Offline Policy Engine
* Depends **only** on `cantus-core`. Simple apps skip `cantus-keysig` and rely directly on `IdentityToken.in_group(...)`.
* Evaluates `(IdentityToken, Action, Resource, Context)` locally and in-memory using dynamic RBAC, ABAC, and cycle-safe ReBAC rules with explicit-deny precedence. Applications synchronizing policies across devices are responsible for signing and distributing policy snapshots inside encrypted envelopes.

### 4.5 `cantus-cadence` — Offline-First Sync, Queries & Hybrid Transport
* **Field-Level & Collaborative Text CRDT:** Per-field `Hlc` timestamps (`LastWriteWins` default; causal-ancestry `PreserveConflicts` opt-in) plus RGA collaborative `TextCrdt` with persistent out-of-order pending queues and bounded zero-dependency hierarchical Myers LCS diffing (`char -> line -> word -> char` via `diff_to_ops`) on `[collab]` entity saves so multiple distant edits (even alongside large pastes) merge cleanly with concurrent remote edits in unchanged spans.
* **Epoch Keyring & Seamless Key Rotation:** `CadenceEngine::add_historical_key` registers local-only historical keys (decrypting pre-rotation local snapshots & archives without authorizing new remote writes under retired keys), while `add_historical_key_with_cutoff` accepts pre-rotation in-flight remote ops up to an explicit HLC timestamp cutoff; `rekey_local_snapshots` handles eager batch re-encryption, `LocalSnapshotKeyMissing` quarantines remote ops cleanly, and local snapshot decrypt/re-seal errors are isolated as `CadenceError::Storage` so oversized or corrupt local snapshots never silently drop remote ops.
* **Typed Entities, Queries, Search & Backups:** `cantus_entity!` macro with schema-evolution defaults, fluent query builders (`where_*`, `select`, `group_by`, `page`), atomic `UnitOfWork`, device-local $O(1)$ equality + full-text search indexes, framed streaming `OctaveArchive` backup/restore + JSON export + `GfsRetentionPolicy`.
* **Dual-Channel Live Protocol:** Durable persisted CRDT op channel (byte-budgeted `push_ops` chunking, server-clamped `PullOps` limits, durably quarantining wrong-epoch, missing-local-key, or clock-skewed remote ops in Migration v2 `cadence_quarantined_ops` up to `4,096` per Octave with a configurable 7-day default TTL and `QuarantineFull` cursor hold, permanently rejecting tampered held-key ciphertexts, malformed/corrupt frames, retired-key remote writes, and abusive remote HLC counters in `rejected_ops`, non-blocking `retry_quarantined_ops`, and backward-compatible v1 snapshot and v1 unkeyed-`OpId` decoding) + strictly in-memory ephemeral presence channel (live cursors & selections).
* **Two-Stage Deletion & Blind-Relay Op Purge:** Default soft-delete (`Trash`, preserving concurrent offline edits) vs. permanent `shred_record` (fail-closed local `PRAGMA secure_delete = ON`, AAD-bound `is_shred` envelope flag verified by blind relays on `PurgeRecordOps`, atomic quarantine purge inside `commit_batch`, and durably queued `cadence_pending_purges` with exponential backoff (`60s`–`24h`) and surfaced error diagnostics in `SyncSummary` / `last_purge_errors()` without blocking remote pulls).
* **Large Attachments:** Out-of-band chunked, content-addressed (`BLAKE3`) `Fermata` blob store fetched lazily with tamper verification.
* **Transport-Agnostic `SyncTransport` Trait:**
  * **Blind Relay (`BrokerClient`):** Mutually authenticated `cantus-fermata::channel` TCP stream to `cantus-broker` with mandatory key pinning (explicit opt-in for TOFU).
  * **Offline LAN P2P (`LanPeerNode` / `LanPeerTransport`, `lan-p2p` feature):** Direct TCP Noise sync with mandatory peer allow-list plus 50-byte blinded rotating keyed-`BLAKE3` UDP discovery beacons hiding `OpusId` and TCP port.

### 4.6 `cantus-score` — Optional Tamper-Evident Audit Log
* Fluent `ScoreLogger::builder()`, process-wide `ScoreRegistry`, and `AuditQuery`.
* Encrypted-by-default (`Fermata` envelopes) with explicit opt-in plaintext mode, pluggable sync and background async sinks (`Memory`, `SQLite` sharing canonical checksummed `_cantus_migrations` + fail-closed `PRAGMA secure_delete = ON`, `Console`, `FileColdBundleStore` with atomic owner-only file writes), structured `ScoreError::PartialWrite` fan-out reporting carrying the committed `SignedAuditEntry` plus exact 0-based `failed_sink_indices` for targeted backfill, offline hash-chain + rollback verification, and `Hot -> Cold Bundles -> Hard Expiry` cascading retention compaction.

### 4.7 `cantus-broker` — Standalone Blind Identity & Sync Node
* Single binary (`cantus-broker`) and embeddable Rust library (`BrokerServer::builder()`, `BrokerClient::builder()`).
* Zero-dependency `cantus-broker.toml` configuration and passphrase-sealed `BrokerKeyBundle` v2 persisting `node_identity`, `authority_keypair`, `totp_seal_key`, and off-DB `OpaqueServerSetup` across restarts (with an explicit stderr warning if started with an unsealed key file).
* Default-on per-connection `IdentityToken` + `(OpusId, OctaveId)` + `"cantus-broker"` audience authorization with server-owned wall clock enforcement (live expiry, future-`iat`, and revocation checks on every authorized RPC), normalized peer-IP / IPv6 `/64` rate throttling & login-begin budgets across password and Passkey RPCs, verified `PurgeRecordOps` (`keep_op_id` existence check + `server_seq < keep_seq`), and verified-by-default client roster reads (`BrokerClient::list_group_roster`).
* Shared SQLite connection (`_cantus_migrations` across `"cantus-clef"` and `"cantus-broker"`) with fail-closed `PRAGMA secure_delete = ON`.

### 4.8 `cantus-ffi` — Unified Secure C-ABI & Multi-Language Bindings
* Single shared library (`cantus_ffi.dll` / `.so` / `.dylib` / `cantus_ffi.wasm`) trapping all secret keys inside Rust zeroizing memory (with opt-in `os-mlock` page locking) behind opaque `u64` handles stored in an `Arc`-backed `RwLock<BTreeMap>` arena (releasing the global map lock before Argon2id, network I/O, IPC, or CRDT work; the global map recovers from lock poisoning while stateful `StreamSession`/`CadenceEngine` handles fail closed until freed), live revocation-checked `cantus_clef_verify_token`, pre-work output-pointer validation, `isize::MAX` slice guards, and full-capacity (`0..cap`) buffer zeroization.
* **Secure by Default:** `cantus_broker_start_in_memory` enforces authenticated sessions by default (exposing blind OPAQUE register, login, and token-auth C APIs), `cantus_ipc_server_start_unlocked` enforces per-app isolation by default (`cantus_ipc_server_issue_app_descriptor` + `cantus_ipc_server_revoke_app_token`), `fast_test_kdf != 0` is rejected in production builds unless compiled with the opt-in Cargo feature `fast-test-kdf`, and `cantus_clef_open_sqlite` persists and reloads its owner-only `<db_path>.keys` sidecar bundle across restarts. All four native host bindings (.NET, Python, Go, Java) require 32-byte server verifying keys for `BrokerClient` pinning, load native libraries from explicit/base-directory absolute paths, wipe temporary managed secret copies, and expose controller descriptors one-shot (`TakeControllerDescriptor`); the TypeScript WASM binding covers `Fermata`, `Clef`, `Keysig`, and `Cadence` directly in-process.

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
   * `cantus-cadence` Epoch Keyring (`add_historical_key` / `rekey_local_snapshots`) for seamless key-rotation sync & mixed-epoch queries, hierarchical Myers LCS diffing (`char -> line -> word`) for `[collab]` saves, persistent out-of-order `TextCrdt` pending queues, per-Octave non-evicting durable remote op quarantine holding cursors on `QuarantineFull`, permanent rejection (`rejected_ops`) of tampered held-key ciphertexts and malformed envelopes, non-blocking retry diagnostics (Migration v2), atomic shred quarantine purge + exponential-backoff blind-relay purges (`PRAGMA secure_delete = ON` verified fail-closed), keyed `OpId`s with v1 snapshot/op backward compatibility, atomic `UnitOfWork` rollback preservation, and causal `PreserveConflicts` ancestry.
   * `OPAQUE` modeled on RFC 9807 over `BLAKE3` (`Ristretto255-OPRF + Argon2id + 3DH` mutual `session_key`, OWASP 19 MiB `MIN_PRODUCTION` KDF floor across both raw `cantus-fermata` and `cantus-clef`, `XChaCha20-Poly1305`-sealed server login challenges with indexed expiry purge, per-`(user, client_tag)` eviction, and fail-closed global cap, work-matched stored fake-KE2 anti-enumeration, and multi-bucket fail-closed peer/user/account rate limiting + login-begin budgets) across `cantus-fermata`, `cantus-clef` (SQLite Migrations `v3`–`v4`, fail-closed `PRAGMA secure_delete = ON`), and `cantus-broker` (`BrokerKeyBundle` v2).
   * Hardened `Stream` (`0x02`) with per-message `Ed25519` sender signatures, unique-leaf, unique-signing-key, and 1-to-1 roster/grant commit validation, admin-leaf-pinned commit authorization (`pinned_admin_key` on `join_from_commit`), immediate `epoch_secret` zeroization, and per-sender + single-pass global (`4,096`) FIFO skipped-key eviction caps.
   * Fail-closed transport pinning (`BrokerClient` + `LanPeerNode`), server-owned broker wall clock with per-RPC `"cantus-broker"` audience/expiry/future-`iat`/revocation checks, normalized peer-IP / IPv6 `/64` throttling across password and Passkey RPCs, verified `PurgeRecordOps` with fail-closed `PRAGMA secure_delete = ON`, and verified-by-default head-hash pinned signed roster reads (`BrokerClient::list_group_roster`).
   * Hardened Mode 2 OS IPC (`0600` Unix Domain Sockets & kernel-ACL Windows Named Pipes with `PIPE_REJECT_REMOTE_CLIENTS`, `FILE_FLAG_FIRST_PIPE_INSTANCE`, explicit owner + Protected Owner-Only SID DACL, overlapped `io_timeout`, `SECURITY_IDENTIFICATION`, documented same-user OS trust boundary), per-app 256-bit bearer token isolation & revocation, atomic symlink-safe owner-only file writes (`cantus_core::os_security` across Clef, Broker, and Score cold bundles), canonical checksummed `_cantus_migrations` + `ScoreError::PartialWrite` failed sink indices in `cantus-score`, `Arc`-based lock-free `cantus-ffi` arena with fail-closed poisoned stateful handles, opt-in `fast-test-kdf` feature gate, full-capacity buffer zeroing, and hardened `.NET`/Python/Go/Java/TypeScript bindings.
5. **Reserved Post-1.x Milestone:** Runtime `postgres` storage adapter (dialect SQL already rendered & verified by `MigrationBuilder`).
