# Cantus Architecture Blueprint (`syl-cantus-rs`)

**Category:** Zero-knowledge, local-first identity, encryption, and sync foundation for sovereign applications.  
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
1. **Zero Plaintext in Server RAM:** All encryption and decryption occur exclusively on client devices via `cantus-fermata`. Server-side encryption at rest (KMS/TDE) is never relied upon for confidentiality.
2. **Passwords Never Cross the Wire:** Authentication uses **OPAQUE** (asymmetric PAKE) and **Passkeys (WebAuthn + PRF)** so even a compromised VM terminating TLS never observes plaintext passwords.
3. **Metadata Minimization:** On untrusted servers, every `Opus`, `Octave`, `Group`, and `Record` is stored as an opaque random UUID. Human-readable names, user attributes, and filenames live inside encrypted `Fermata` envelopes padded into fixed size buckets (e.g., 4 KB multiples).
4. **Defense Against Active Server Tampering:**
   * Every `Fermata` AEAD operation binds `(opus_id, octave_id, record_id, version)` as **Associated Data (AAD)** to prevent ciphertext swapping and rollback attacks.
   * Group rosters, key epochs, and `Keysig` policy updates are **client-signed by Admin Ed25519 keys** in an append-only hash chain so a rogue VM cannot forge membership.
5. **Post-Quantum Harvest Protection:** `Fermata` envelopes are algorithm-agile and support **hybrid PQ key exchange (`X25519 + ML-KEM-768`)** from day one.
6. **Client Code Trust:** Prefer signed native client binaries (desktop/mobile/CLI) over dynamically served untrusted web JS. Any browser client is treated as a lower-trust delivery tier unless code-verified.

---

## 3. Workspace Layout & Crate Architecture

All core libraries live in **one Cargo Workspace monorepo** (`syl-cantus-rs`) to guarantee atomic protocol evolution, a single `Cargo.lock`, unified `cargo-deny` auditing, and one FFI cross-compilation pipeline. Future products live in their own repositories and consume only the crates/packages they need.

```text
syl-cantus-rs/
├── Cargo.toml                  # Workspace root & shared dependency versions
├── deny.toml                   # Strict dependency & license budget gate
├── crates/
│   ├── cantus-core/            # Shared IDs, HLC clock, canonical binary codec, locked SecretBytes
│   ├── cantus-fermata/         # E2EE Envelope standard (Vault + Stream placeholder) & `prim` boundary
│   ├── cantus-clef/            # Identity library & 3-mode Broker (Embedded / IPC / Network)
│   ├── cantus-keysig/          # Strictly optional RBAC / ABAC / ReBAC policy engine
│   ├── cantus-cadence/         # Offline-first Field + Text CRDT sync, Presence, Blob store
│   ├── cantus-ffi/             # Unified thin C-ABI / UniFFI facade (1 shared native binary)
│   └── cantus-broker/          # Tiny standalone binary: Clef Auth Node + Blind Cadence Relay
└── bindings/
    ├── dotnet/                 # NuGet package (`Cantus`) + P/Invoke SafeHandle wrappers
    ├── python/                 # PyPI wheel (`cantus`)
    ├── typescript/             # npm package (`@cantus/sdk`) with subpath exports
    ├── go/                     # Go module (`cantus`)
    └── java/                   # Maven/Gradle JAR (Java 22+ FFM API)
```

### Sans-I/O Core Rule
The five core crates (`cantus-core`, `cantus-fermata`, `cantus-clef`, `cantus-keysig`, `cantus-cadence`) are strictly **Sans-I/O**—pure synchronous state machines with **zero** async runtime (`tokio`), HTTP client, or heavy ORM dependencies. Networking and async I/O live strictly in `cantus-broker` or optional transport adapter features.

---

## 4. Component Specifications

### 4.1 `cantus-core` — Foundations & Hardened Memory
* **Identifiers:** Strictly typed 128-bit IDs (`OpusId`, `OctaveId`, `GroupId`, `UserId`, `DeviceId`, `RecordId`).
* **Secure Memory (`SecretBytes`):** Volatile zeroization on `Drop`, constant-time equality, redacted `Debug`/`Display` (`[REDACTED]`), and OS memory locking hooks (`mlock` / `VirtualLock`).
* **Canonical Wire Codec:** Deterministic, length-prefixed binary TLV encoder/decoder with strict size and recursion depth limits. All cryptographic signing and hashing operate exclusively on canonical binary bytes—never JSON.
* **Hybrid Logical Clock (`Hlc`):** Combines bounded physical time, monotonic logical counter, and `DeviceId` tie-breaker to prevent client clock skew from breaking sync order.

### 4.2 `cantus-fermata` — E2EE Envelope & Key Hierarchy
* **Isolated Layer 0 Boundary (`fermata::prim`):** Minimal internal trait boundary (`aead_seal/open`, `hash`, `kdf`, `pwhash`, `sign/verify`, `dh`, `kem_encap/decap`) backed initially by an audited, minimal primitive provider, replaceable later without touching any other crate.
* **Binary Envelope Header:**
  * `version` (1 byte)
  * `envelope_mode` (1 byte): `0x01 = Vault (Epoch Keys)` *(primary)* · `0x02 = Stream (MLS / RFC 9420)` *(reserved placeholder)*
  * `cipher_suite` (2 bytes): e.g., `XChaCha20-Poly1305 + X25519 + ML-KEM-768 + BLAKE3`
  * `wrapped_deks[]`: Per-record 256-bit DEK wrapped for target `EpochKey` / recipients
  * `padded_ciphertext`: AEAD payload padded to bucket boundaries, authenticated with `AAD = (opus_id || octave_id || record_id || version || header_bytes)`.
* **Key Isolation & Recovery:**
  * **Per-App Key Scoping:** Apps never receive the raw `User Master Key`; `Clef` derives isolated app keys via HKDF.
  * **Recovery:** **Personal Recovery Kit** (BIP-39 / printable QR) enabled by default + optional **Octave Admin Escrow** (per-Octave opt-in for enterprise continuity & SSO unlock).

### 4.3 `cantus-clef` — Three-Mode Identity & Multi-App Sharing
* **Mode 1 — Embedded:** Drop-in app-local encrypted SQLite store.
* **Mode 2 — Local Broker:** Local IPC (Unix Domain Socket / Windows Named Pipe) vault allowing multiple apps on one device to share accounts offline.
* **Mode 3 — Network Node:** Standalone `cantus-broker` node on home/office LAN or cloud VM.
* **Auth Capabilities:** Password policy engine + OPAQUE login, TOTP MFA, Passkeys (WebAuthn), custom optional user attributes.
* **Offline Verification:** Ed25519-signed `IdentityToken`s verified offline in microseconds; cached encrypted verifiers for offline sign-in.
* **Optional Federation (`federation` feature):** SAML 2.0, OIDC (Relying Party & Provider), and SCIM 2.0 compiled only when enabled.

### 4.4 `cantus-keysig` — Optional Dynamic Policy Engine
* Depends **only** on `cantus-core`. Simple apps skip `cantus-keysig` and rely on `IdentityToken.in_group(...)`.
* Evaluates `(IdentityToken, Action, Resource, Context)` locally and offline using dynamic RBAC, ABAC, and ReBAC rules.

### 4.5 `cantus-cadence` — Offline-First Sync, Live Editing & Hybrid Transport
* **Field-Level CRDT:** Per-field `Hlc` timestamps; deterministic Last-Write-Wins default for scalars with opt-in per-field override.
* **Collaborative Text CRDT (`text-crdt` feature):** Character/block-level CRDT for free-form text fields and documents.
* **Dual-Channel Live Protocol:** Durable persisted CRDT op channel + in-memory ephemeral presence channel (live cursors & selections).
* **Two-Stage Deletion:** Default soft-delete (moves to Trash while preserving concurrent offline edits) vs. explicit hard-delete/`shred: true` (permanent tombstone + per-record DEK destruction).
* **Large Attachments:** Out-of-band chunked, content-addressed `Fermata` blob store fetched lazily.
* **Transport-Agnostic `SyncTransport` Trait:**
  * **Phase 1 — `RelayTransport`:** WebSocket / QUIC + Noise encrypted stream to blind `cantus-broker`.
  * **Phase 2 — `LanPeerTransport`:** Local Wi-Fi / LAN direct sync using blinded rotating mDNS beacons + mutual Noise handshakes.

---

## 5. Storage & Multi-Language Packaging Strategy

* **Storage Traits (No Heavy ORM):** Domain traits (`ClefStore`, `CadenceStore`) backed by pure-Rust dialect-aware migrations (`cantus-core::migration::MigrationBuilder`, rendering both SQLite and PostgreSQL DDL), component-namespaced history (`_cantus_migrations(component, version)`), and strict crate table prefixes (`clef_*`, `cadence_*`). **SQLite** verified first; **PostgreSQL** deferred post-v1.
* **Single Unified Native Binary (`cantus-ffi`):** One shared library (`cantus_native.dll` / `.so` / `.dylib` / `.wasm`) keeps all secret keys trapped inside Rust behind opaque handles with zero runtime duplication.

---

## 6. Phased Build Roadmap (`v0.1` -> `v1.0+`)

1. **Phase 1 (`v0.1` — Completed):** Workspace setup, `deny.toml`, `cantus-core` (zero-dep foundations, 4-part version info, pure-Rust dialect migrations), `cantus-fermata` (`prim` boundary + `Vault` binary envelope + `Stream` placeholder).
2. **Phase 2 (`v0.2` — Completed):** `cantus-clef` (split-key ZK auth, TOTP, Passkeys, Recovery Kit, Octave Escrow, `sqlite` adapter + pure-Rust migrations) + Mode 2 Local IPC broker, validated with multi-app harnesses.
3. **Phase 3 (`v0.3` — Completed):** `cantus-cadence` (Field CRDT, Soft-Delete/Shred, Text CRDT, Ephemeral Presence, Blob Store, blind relay + shared SQLite coexistence).
4. **Phase 4 (`v0.4` — Completed):** `cantus-keysig` (RBAC/ABAC/ReBAC), `cantus-ffi` unified C-ABI binary, and verified bindings for `.NET 11`, `Python 3.15`, `Go 1.27`, `Java 25 FFM`, and `TypeScript 7 / Node 26 LTS`.
5. **Phase 5 (`v1.0` — Completed):** `cantus-fermata::channel` (mutually authenticated Noise-style encrypted framing), live standalone `cantus-broker` TCP server & `BrokerClient` (`impl SyncTransport`) with fluent builders, `LanPeerTransport` (blinded rotating UDP discovery + direct P2P sync under `lan-p2p`), and `cantus-clef` `federation` (OIDC PKCE + `EdDSA` JWT, SAML 2.0 with replay cache, SCIM 2.0 provisioning).
6. **Post-v1 Reserved Milestones:** `postgres` storage adapter (dialect SQL already rendered & verified by `MigrationBuilder`) and `cantus-fermata` `Stream` mode (`0x02` MLS / RFC 9420).
