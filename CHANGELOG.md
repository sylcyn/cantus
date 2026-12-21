# Changelog

## 1.4.0 — Research preview

**Fresh installs only.** There is no upgrade path from 1.3 or earlier nightly builds. Start with a new database, configuration and key files. Use matching clients and relay.

### Highlights

- Cadence supports typed records, collaborative text, local search and encrypted archives. Echo provides self-hosted sync with invite-only registration by default.
- Clef handles identity and app grants. Applications choose where to enforce Keysig policies and record Score audit events.
- Tonic and Fermata provide shared types, secret storage, encryption and recovery. Native hosts use the unified C API.

### Breaking changes

- `cantus-core` is now `cantus-tonic`. `cantus-broker` is now `cantus-echo`. The earlier .NET, Python, Go, Java and TypeScript bindings are no longer distributed.
- **C ABI 2** requires rebuilding hosts against the [current header](crates/cantus-ffi/include/cantus.h). Check `cantus_abi_version()` before other calls. See the [installation guide and replacement APIs](docs/architecture.md#7-installing-the-140-preview).

Tested on Windows and Linux x86-64. WebAssembly remains experimental. Cantus has not undergone an independent security audit. Use synthetic data and keep this preview out of production. [Report security issues privately](SECURITY.md).
