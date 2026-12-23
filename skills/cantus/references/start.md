# Start a Cantus app

Use `config.capabilities().supports(Feature::Echo)` to check build support and `session.profile()` to distinguish local, Echo online, Echo offline, IPC and governed logins. Neither grants permission or checks live connectivity.

For a persistent CLI, follow [Cantus Tasks](../../../examples/tasks/README.md). Use `local_sqlite` to reuse the workspace device or pin an explicit device with `sqlite` and `device`. Run `cargo test --locked -p cantus-tasks` to verify fresh processes.

For a single-user app, start with the [local facade](../../../crates/cantus/examples/local_workspace.rs). Set a stable nonzero device ID. Use `create` once, `open` on later launches and `login` for each session. `create` makes the user account and its workspace together, and returns the account's recovery kit. Use a private handoff such as `RecoveryKitFile`, read the saved kit back, pass that to `confirm_recovery_kit` and never log it. Never fall back to creation after a failed open. Memory retains data only while a store handle lives. Enable `cantus/sqlite` for persistence and start each independent run with fresh data.

~~~sh
cargo run --locked -p cantus --example local_workspace
~~~

### No account

If the app never signs anyone in, use a vault. Turn off default features and enable `cantus/windows-protection`. Check that `cargo tree -e normal,build` in the app lists no `cantus-clef`.

- Build a `VaultConfig` with `Cantus::vault(name).sqlite(path).device_protected(WindowsKeyProtector::current_user())`.
- Call `create` once with `VaultRecovery::WithKit(VaultKitFile::create(path)?)`, with the kit outside the app's data folder. Use `DeviceOnly` only if the user accepts permanent loss.
- Call `open` on later launches. Never fall back to `create` after a failed open.
- On `Error::ProtectorUnavailable` or a new PC, ask for the kit and call `recover`, which saves a replacement kit. After any error keep both kits and use `verify_kit` to see which one works.
- Tell the user it is protected by their Windows sign-in, and that other programs they run could still open it.

A `Vault` has the same record methods as a session. A trusted host can implement `KeyProtector` for another system. Never ship one that keeps the key in the file or the app. Follow [Tasks](../../../examples/tasks/src/vault.rs).

~~~sh
cargo test --locked -p cantus --no-default-features --features windows-protection
cargo test --locked -p cantus-tasks --test vault
~~~

### Shared identity

For a shared identity, use `cantus/ipc` and [the scoped broker test](../../../crates/cantus/tests/ipc.rs). Pass an app descriptor and trusted authority to `replica.attach_ipc`. A sibling descriptor must fail and a locked broker must stop access.

~~~sh
cargo test --locked -p cantus --features ipc --test ipc
~~~

For direct crate use, choose the identity boundary before configuring storage. Check [Clef features](../../../crates/cantus-clef/Cargo.toml) in the selected checkout.

- **One app.** Follow the memory or SQLite path in the [Clef harness](../../../crates/cantus-clef/tests/multi_app_harness.rs). Keep registration separate from login. Reopen the same store with the same identity material. The harness uses weak test-only `FAST_ARGON2` settings. Never copy them. Prefer the facade for a persistent app, since it also stores the wrapped keys.
- **Several local apps with Clef.** Follow the [IPC example](../../../crates/cantus-clef/examples/mode2_multi_app_ipc.rs). Give each app its own scoped descriptor. Keep the controller with the broker owner. Unsandboxed processes under the same OS account share a trust boundary.
- **Remote identity.** Follow [Echo setup](../../../README.md#sync-with-echo). Local sign-in alone does not establish a remote session.

Start each independent run in a fresh data directory. Keep credentials, descriptors and keys out of logs. Use the [installation notes](../../../docs/architecture.md#7-starting-a-fresh-workspace) when checking compatibility.

~~~sh
cargo test --locked -p cantus-clef --features sqlite --test multi_app_harness multi_app_harness_over_
~~~

Expect both store cases to pass. For a persistent app, also verify that reopening finds the original workspace and that failed login creates no replacement account.

### Passkeys

Enable `cantus/windows-passkeys` for the Windows prompt or `cantus/passkeys` for a trusted host adapter. Set `Config::passkey_domain` to the same controlled DNS host at creation and reopen. With a fresh password check, use `app.add_passkey(credentials, label, &WindowsPasskeys)` or `app.remove_passkey(credentials, label)`. After restart use `app.login_with_passkey(label, &WindowsPasskeys)` and read `session.sign_in_methods()`. Keep the password and kit paths. Never transmit PRF outputs.

For an Echo account, start the relay with the same domain (`serve --passkey-domain`) and use a replica. `replica.add_passkey(target, approval, label, prompt)` and `remove_passkey(target, approval, label)` take `Approval::Password` or `Approval::Passkey`. `login_remote_with_passkey(target, prompt)` works on a new device without a username. After that, `login_offline_with_passkey(prompt)` works there until the original expiry. On `Error::NoOfflineAccess`, sign in online. Tell the user that removing a passkey ends online sessions at once but not offline access another device already has.

See [Tasks](../../../examples/tasks/README.md#local-passkeys-on-windows) for provider cleanup. Verify with `cargo test --locked -p cantus-tasks --bin cantus-tasks passkeys::tests` and report physical provider checks separately.
