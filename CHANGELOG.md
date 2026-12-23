# Changelog

## 0.1.0 — Unreleased

- Governed unchanged writes return `AuditStatus::NoChange`. Delivery uses ordered pages and metadata-only backlog counts. Custom outbox stores implement `pending_summary`, `pending_end` and `pending_page`.
- Facade archives have a 64 MiB encrypted size limit. Check compiled support with `capabilities().supports(Feature::Sqlite)` in place of `sqlite_available`. Use `session.profile()` for the login type. Echo distinguishes transport and identity failures.

**Fresh installs only.** Identify builds by commit. Use a new database, configuration and keys for each independent run.

- Tasks requires `--kit-out PATH` for init, recover, replace-kit and restore-backup. Choose a fresh file outside the workspace.
- Audit dispatch requires both `workspace:status` and `workspace:audit:deliver`. Echo sessions without a sync observation report `Unavailable`. Online revocation leaves existing offline leases valid until expiry.
- The new `cantus` crate wires identity, records, recovery and sync together for one account. Add `echo` for independent devices, `ipc` for a shared local identity and `governance` for policy and audit delivery.
- [Tasks](examples/tasks/README.md) demonstrates independent devices, recovery, and [a combined workflow](examples/tasks/tests/rehearsal.rs) with a restricted viewer and interrupted audit delivery.
- The [two guides](AGENTS.md) cover implementation and review through direct files or supported slash commands.
- Restoring an archive verifies hidden deletion markers. An offline login cannot overwrite a newer cached grant.
- Creating or restoring a local workspace creates its account and returns that account's recovery kit. `App::recover` uses it to set a new password and issues a replacement kit. Echo accounts have no kit yet.
- Entities map logical fields to stored names. Queries can be watched, and trashed records can be permanently deleted.
- Importing an older archive no longer restores permanently deleted records.
- `cantus-echo serve` prints the full client pin.
- The Score retention example registers its administrator signer before verifying the chain.
- Session tokens, invites and login proofs no longer appear in debug output.

Accounts cannot share records through the facade, governed sessions cannot sync, and Clef passkeys are not WebAuthn. See the [current limits](skills/cantus/SKILL.md#current-limits).

### Underlying libraries

- Cadence supports typed records, collaborative text, local search and encrypted archives. Echo provides self-hosted sync with invite-only registration by default.
- Clef handles identity and app grants. Applications choose where to enforce Keysig policies and record Score audit events.
- Tonic and Fermata provide shared types, secret storage, encryption and recovery. Native hosts use the unified C API.

### Breaking changes

- `cantus-core` is now `cantus-tonic`. `cantus-broker` is now `cantus-echo`. The earlier .NET, Python, Go, Java and TypeScript bindings are no longer distributed.
- **C ABI 2** requires rebuilding hosts against the [current header](crates/cantus-ffi/include/cantus.h). Check `cantus_abi_version()` before other calls. See the [installation guide and replacement APIs](docs/architecture.md#7-starting-a-fresh-workspace).

Tested on Windows and Linux x86-64. WebAssembly remains experimental. Cantus has not undergone an independent security audit. Use synthetic data and keep this preview out of production. [Report security issues privately](SECURITY.md).
