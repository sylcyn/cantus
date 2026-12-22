# Changelog

## 1.5.0 — Unreleased

**Fresh installs only.** Stores from 1.4 and earlier nightly builds are not supported.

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
