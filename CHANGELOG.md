# Changelog

## 0.1.0 — Unreleased

**Fresh installs only.** Identify builds by commit. Start each independent run with a new database and keys. Use the same commit across devices and the relay.

- **Application facade.** Use `cantus` for local accounts, sessions and encrypted records in memory or SQLite. Enable `ipc` to share a local identity across apps.
- **Data.** Map typed fields, batch changes, watch queries and edit collaborative text offline. Move records between workspaces with encrypted archives up to 64 MiB.
- **Sync.** Enable `echo` to sync independent devices on one account through a self-hosted relay. Cached offline access lasts until the original lease expires.
- **Recovery.** Local accounts have recovery kits. [Cantus Tasks](examples/tasks/README.md#recovery-kit) saves each new kit to a private file with `--kit-out PATH`. Echo accounts have no kit.
- **Governance.** Enable `governance` for local policy checks and queued audit delivery. Dispatch requires both `workspace:status` and `workspace:audit:deliver`. See the [restart and retry example](examples/tasks/tests/rehearsal.rs).
- **Native integration.** Use [C ABI 2](crates/cantus-ffi/include/cantus.h) on Windows and Linux x86-64. WebAssembly support is experimental.

See the [current limits](skills/cantus/SKILL.md#current-limits) and [security policy](SECURITY.md) before evaluating Cantus. Use synthetic data and keep development builds out of production.
