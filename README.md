# Cantus (`syl-cantus-rs`)

A zero-knowledge, local-first identity, encryption, and synchronization toolkit for sovereign applications.

## Design Goals

* **Hostile-Cloud Security:** Assumes cloud hosts, VMs, and networks can be inspected at any time. All user data, metadata, and keys remain client-side; servers operate strictly as blind encrypted relays.
* **Offline-First & Multi-App Ready:** Works standalone with embedded storage or across multiple applications via a shared identity broker and deterministic CRDT sync.
* **Sans-I/O Core & Lean Dependencies:** Core libraries are pure synchronous state machines with minimal transitive dependencies, making cross-platform FFI packaging (.NET, TypeScript, Python, Go, Java) fast and predictable.

## Domain Model

`Opus` (Organization) -> `Octave` (Tenant / Location) -> `Group` -> `User`

## Workspace Crates

| Crate | Purpose |
| :--- | :--- |
| `cantus-core` | Shared typed IDs, Hybrid Logical Clock (`Hlc`), canonical binary codec, and zeroizing secret memory (`SecretBytes`). |
| `cantus-fermata` | End-to-end encrypted envelope standard (`Vault` epoch keys + reserved `Stream` mode) and isolated Layer 0 primitive boundary. |
| `cantus-clef` | Three-mode identity & authentication library (OPAQUE, TOTP, Passkeys, Recovery Kits, optional Octave Escrow & Federation). |
| `cantus-keysig` | Optional offline RBAC / ABAC / ReBAC policy evaluation engine. |
| `cantus-cadence` | Offline-first field & collaborative text CRDT sync, ephemeral cursor presence, soft-delete/shred lifecycle, and pluggable transports. |
| `cantus-ffi` | Unified C-ABI native binary facade with opaque handles for multi-language bindings. |
| `cantus-broker` | Standalone executable for self-hosted / LAN `Clef` identity and blind `Cadence` sync relay. |

## Documentation

* [Architecture Blueprint](docs/architecture.md)

## Development

```bash
cargo test --workspace
cargo clippy --workspace --all-targets
cargo fmt --all -- --check
```
