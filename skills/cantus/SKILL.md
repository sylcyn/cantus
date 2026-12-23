---
name: cantus
description: Build or change a Rust application using Cantus. Use for setup, identity, records, offline collaboration, sync, permissions, audit logging, recovery or FFI integration.
---

# Cantus

Use `/cantus [mode] <task>` or describe the change in plain language. Check the app's resolved Cantus version and enabled features against the [workspace](../../Cargo.toml). The [facade](../../crates/cantus/Cargo.toml) and components share version `0.1.0`. Match commits and start each independent run with fresh stores.

## Choose the next step

Default to `auto`. Select the smallest set of modes that produces the requested outcome. Start with the first dependency and open the next reference only when needed. Reuse a loaded reference across modes. For example, “persist notes offline and sync them between my devices later” starts with `start`, then `data`, then `sync`.

| Mode | Use for | Read |
| --- | --- | --- |
| `start` | Project setup, store selection, provisioning, vaults with no account | [Setup](references/start.md) |
| `identity` | Login, app grants, shared local identity | [Setup](references/start.md) |
| `data` | Typed fields, queries, batches, concurrent edits | [Data](references/data.md) |
| `recovery` | Backups, archives, restore, recovery material | [Data](references/data.md) |
| `access` | Enforcing Keysig decisions | [Access and sync](references/access-sync.md) |
| `audit` | Recording and delivering Score events | [Access and sync](references/access-sync.md) |
| `sync` | Connecting to Echo and reconciling replicas | [Access and sync](references/access-sync.md) |
| `ffi` | Native or WebAssembly host integration | [C header](../../crates/cantus-ffi/include/cantus.h) |

An explicit mode directs the current request. Keep that focus until the task changes or the user selects another mode. `auto` resumes inference. Reconsider routing on each follow-up. With no task, ask what to build. If the goal changes to planning or assessment, follow [Maestro](../maestro/SKILL.md) and pause edits. “Log changes” means Cantus audit. “Assess log delivery” means Maestro audit.

For an offline task, start with setup and then data. Add sync only on request. After `/cantus ffi`, `/cantus auto` releases that focus. A backup request selects recovery. After a review, implement only the approved change. A new review switches back to Maestro. If slash commands are unavailable, open this file and use the same mode names in plain language.

## Current limits

Tell the user before building if the request needs one of these. Offer the nearest supported option.

- **Shared workspaces.** The facade seals records under a key personal to one account. Two accounts cannot share records through it.
- **Recovery.** A local account has a printable recovery kit. An Echo account has a private recovery file. Both reset a lost password and remove every passkey, so offer to add them again. Neither restores unsynced data from a lost device, so sync often or keep a backup. Echo recovery refuses accounts with TOTP.
- **Vaults.** A vault needs no account, but only Windows can protect its key today. It cannot sync, share or apply a policy, and other programs run by the same user can open it. Offer a kit first. `DeviceOnly` can lose the data for good.
- **Passkeys.** Local workspaces and Echo accounts accept passkeys through a trusted prompt with repeatable PRF output. The password stays and can't be removed. Use [setup](references/start.md#passkeys) for Windows. Browser handoff is unavailable. Echo refuses accounts with TOTP.
- **Groups and roles.** Governed sessions assert only the local user. The host must resolve “finance users” to user IDs in the policy.
- **Governed sync.** Governed sessions cannot sync, back up or permanently delete. Policy limits that session, not the store beneath it.
- **Untrusted members.** Changes are not signed by their author. Sync only with devices and relays the user trusts.
- **Scheduling.** Backups, sync and audit delivery run only when the app calls them.

## Verify

From the Cantus checkout, run the check in the reference you opened. Use synthetic data and verify the outcome in the consuming app when available. For `ffi`, run the command below, check [target support](../../docs/architecture.md#targets-and-build-profiles), compare the ABI before other calls and respect handle and buffer ownership.

~~~sh
cargo test --locked -p cantus-ffi --lib
cargo build --release --locked -p cantus-ffi --target wasm32-unknown-unknown
~~~

Expect ABI 3. The experimental WebAssembly build needs host randomness and supports in-memory operations. A successful build alone cannot verify a host. Report what changed, evidence of success and anything untested. Keep secrets out of output. Never ship `fast-test-kdf` builds.
