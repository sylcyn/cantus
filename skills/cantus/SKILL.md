---
name: cantus
description: Build or change a Rust application using Cantus. Use for setup, identity, records, offline collaboration, sync, permissions, audit logging, recovery or FFI integration.
---

# Cantus

Use `/cantus [mode] <task>` or describe the change in plain language. Check the app's resolved Cantus version and enabled features against the [workspace](../../Cargo.toml). The 1.4 preview uses individual crates. Nightly adds the local facade. Assume fresh stores between development versions unless the maintainer specifies a compatibility target.

## Choose the next step

Default to `auto`. Select the smallest set of modes that produces the requested outcome. Start with the first dependency and open the next reference only when needed. Reuse a loaded reference across modes. For example, “persist shared notes offline and sync later” starts with `start`, then `data`, then `sync`.

| Mode | Use for | Read |
| --- | --- | --- |
| `start` | Project setup, store selection, provisioning | [Setup](references/start.md) |
| `identity` | Login, app grants, shared local identity | [Setup](references/start.md) |
| `data` | Typed fields, queries, batches, concurrent edits | [Data](references/data.md) |
| `recovery` | Archives, restore, recovery material | [Data](references/data.md) |
| `access` | Enforcing Keysig decisions | [Access and sync](references/access-sync.md) |
| `audit` | Recording and delivering Score events | [Access and sync](references/access-sync.md) |
| `sync` | Connecting to Echo and reconciling replicas | [Access and sync](references/access-sync.md) |
| `ffi` | Native or WebAssembly host integration | [C header](../../crates/cantus-ffi/include/cantus.h) |

An explicit mode directs the current request. Keep that focus until the task changes or the user selects another mode. `auto` resumes inference. Reconsider routing on each follow-up. With no task, ask what to build. If the goal changes to planning or assessment, follow [Maestro](../maestro/SKILL.md) and pause edits. “Log changes” means Cantus audit. “Assess log delivery” means Maestro audit.

## Verify

Run the relevant check from the Cantus checkout with synthetic data and verify the outcome in the consuming app when available. For `ffi`, check [target support](../../docs/architecture.md#targets-and-build-profiles), compare the ABI before other calls and respect handle and buffer ownership.

~~~sh
cargo test --locked -p cantus-ffi --lib
~~~

Report what changed, evidence of success and anything untested. Keep secrets out of output. Never ship `fast-test-kdf` builds.
