# Changelog

## 0.1.0 — Unreleased

**Fresh installs only.** Identify builds by commit. Start each independent run with a new database and keys. Use the same commit across devices and the relay.

- **Application facade.** Use `cantus` for local accounts, sessions and encrypted records in memory or SQLite. Enable `ipc` to share a local identity across apps.
- **Data.** Map typed fields, batch changes, watch queries and edit collaborative text offline. Move records between workspaces with encrypted archives up to 64 MiB.
- **Sync.** Enable `echo` to sync independent devices on one account through a self-hosted relay. Cached offline access lasts until the original lease expires.
- **Separate accounts.** Each account now has its own log on the relay. Before this, accounts sharing an Octave downloaded each other's encrypted changes, and one could purge another's records from the relay. A group's member list is readable only by its owner and members, and by former members up to their removal. A relay database from an earlier build is refused, so start with a new one.
- **Local edits.** Several programs can edit one database without losing each other's changes. An edit replaces the value stored on this device, even if its clock was fast before a restart. Writing to a permanently deleted record now fails with `RecordShredded`.
- **Recovery.** Local accounts have recovery kits and Echo accounts have private recovery files. Recovering either one ends its old password and passkeys. An Echo file resets a lost password from a new device, ends old online sessions and is replaced each time. [Cantus Tasks](examples/tasks/README.md#recover-an-echo-account) saves both with `--kit-out PATH`. The Echo wire version is 4, so update the relay and every device together.
- **Passkeys.** Enable `passkeys`, or `windows-passkeys` for the native prompt, to unlock a local workspace or sign in to an Echo account from any device, online first and then offline. Echo needs `passkey_domain` set on the relay. Only discoverable ES256 passkeys with PRF support are accepted. The password stays. See [Cantus Tasks](examples/tasks/README.md#echo-passkeys-on-windows).
- **Vaults.** Enable `vault` for an encrypted store with no account, password or network, and `windows-protection` to open it with the user's Windows sign-in. Without default features, a vault app does not contain the account crates. A vault kit recovers a lost Windows key. Creating one with `DeviceOnly` means losing that key loses the data. See [Cantus Tasks](examples/tasks/README.md#a-vault-with-no-account).
- **Features.** Accounts and sessions are now behind the default `identity` feature. Apps that turn off default features and use accounts must name it.
- **Governance.** Enable `governance` for local policy checks and queued audit delivery. Dispatch requires both `workspace:status` and `workspace:audit:deliver`. See the [restart and retry example](examples/tasks/tests/rehearsal.rs).
- **Private files.** Database and key files are created for their owner only and never replace a file another process just made. The relay limits requests before login to 256 KiB, and its plaintext development mode only listens on this machine. On Windows keep databases in a [folder only you can read](docs/architecture.md#review-boundaries).
- **Native integration.** Use [C ABI 3](crates/cantus-ffi/include/cantus.h) on Windows and Linux x86-64. WebAssembly support is experimental.

See the [current limits](skills/cantus/SKILL.md#current-limits) and [security policy](SECURITY.md) before evaluating Cantus. Use synthetic data and keep development builds out of production.
