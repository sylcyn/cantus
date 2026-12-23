# Cantus Tasks

A personal, offline-first CLI. It depends only on `cantus` with the `sqlite`, `echo`, `windows-passkeys` and `windows-protection` features. Use disposable data on a local filesystem that supports hard links. Sync through Echo is optional. There is no audit delivery.

Run `cargo run --locked -p cantus-tasks -- --help` from the repository root to explore the commands. This Bash example reads a password silently once and pipes it to each process. Use a long, mixed-case test password with digits and punctuation. Task arguments and list output are visible to your shell.

~~~bash
workspace=$(mktemp -d)
read -rs -p 'Test password: ' password
printf '\n'
tasks() {
  printf '%s\n' "$password" | cargo run --quiet --locked -p cantus-tasks -- --workspace "$workspace" "$@"
}
kit_dir=$(mktemp -d)
tasks init --kit-out "$kit_dir/first"
id=$(tasks add "Review notes" --priority 5 --description "Check dates" --due 2028-02-29)
tasks list
tasks complete "$id"
tasks list --all
tasks trash "$id"
tasks list --trash
tasks restore "$id"
tasks list --all
tasks status
printf '%s\n' "$password" "add Review appendix" "status" "refresh" "quit" |
  cargo run --quiet --locked -p cantus-tasks -- --workspace "$workspace" watch
unset password
~~~

The directory defaults to the current directory. Only `init`, a first `connect` and `restore-backup` create `tasks.sqlite`. Each command reads one password line from redirected stdin. `add` prints the committed ID. `list` shows open tasks by descending priority, breaking ties by ID. `--all` includes completed tasks. `--trash` shows only trashed tasks. Restoring preserves completion. `delete` permanently removes a trashed task. Older archives keep their copy. An empty list prints `No tasks.` and succeeds. Exit codes are 1 for workspace errors, 2 for input errors, 3 for a missing task or wrong state and 4 for failed login.

Tasks registers [one schema](src/task.rs) on each open. Use `title` in Rust, queries and policies. The stored key remains `name`. A missing `done` reads as `false` until explicitly changed. The [mapping test](tests/mapping.rs) reopens the same SQLite workspace through both views and checks that unrelated edits preserve due dates and unknown fields.

Start with [main](src/main.rs) for the workspace lifecycle, [task](src/task.rs) for field mapping, [commands](src/commands.rs) for typed reads and writes, and [cli](src/cli.rs) for input and errors. Run `cargo test --locked -p cantus-tasks` for the [process test](tests/workflow.rs) and the [device test](tests/devices.rs).

## Recovery kit

`init` creates your account and the workspace that holds it, `tasks.sqlite`. `restore-backup` creates a new account too. All four commands that issue a kit require `--kit-out PATH`. Choose a new file in a trusted private directory outside the workspace. Tasks reserves it with owner-only permissions before making changes and refuses to overwrite an existing file. Store it separately from the database. Anyone holding both can read the tasks.

A failed command may leave an empty or incomplete file. If saving fails after the account changes, use the current password (the new password after recovery) with `replace-kit --kit-out NEW_PATH`. Confirm the replacement before relying on it. Keep these plaintext files out of logs and source control.

- `confirm-kit` checks the kit you saved. `status` shows whether you have done this.
- `recover` sets a new password with the kit. It cancels the old password, the used kit and every passkey on this workspace, then saves a new kit. Add the passkeys you still have again with `passkey-add`.
- `replace-kit` cancels the current kit and saves a new one. Passkeys keep working.

A copy of `tasks.sqlite` made before a change still opens with the password, kit and passkeys from that time. Pipe the password first and the kit second. For `recover`, the first line is the new password.

~~~bash
read -rs -p 'Test password: ' password
printf '\n'
{ printf '%s\n' "$password"; cat "$kit_dir/first"; } |
  cargo run --quiet --locked -p cantus-tasks -- --workspace "$workspace" confirm-kit
unset password
~~~

This kit works for local workspaces only. An Echo account has its own [recovery file](#recover-an-echo-account).

## A vault with no account

On Windows, `--vault` keeps tasks in an encrypted store with no account, password or network. It is protected by your Windows sign-in, so commands never ask for anything. Put `--vault` right after `--workspace`.

~~~powershell
$tasks = ".\target\debug\cantus-tasks.exe"
$dir = (New-Item -ItemType Directory (Join-Path $env:TEMP "tasks-$(New-Guid)")).FullName
$kits = (New-Item -ItemType Directory (Join-Path $env:TEMP "kits-$(New-Guid)")).FullName
& $tasks --workspace $dir --vault init --kit-out "$kits\first"
& $tasks --workspace $dir --vault add "Private note"
& $tasks --workspace $dir --vault list
& $tasks --workspace $dir --vault replace-kit --kit-out "$kits\second"
Get-Content "$kits\second" | & $tasks --workspace $dir --vault check-kit
~~~

- **What it stops.** Other Windows users, and anyone who only has a copy of `tasks.sqlite`.
- **What it does not stop.** Other programs you run, administrators and malware on the PC can open it. A roaming Windows profile can carry the key to another PC.
- **Keep the kit.** Losing your Windows profile, or an administrator resetting your password, can lose the key for good. `recover --kit-out PATH` reads the current kit, protects the vault with the Windows account you are using now and saves a new kit. It needs `tasks.sqlite` too, so a kit does not replace a backup.
- **No kit.** `init --device-only` skips it. If Windows then loses the key, only a separate backup brings the tasks back.
- **If a kit command fails,** keep both files. `check-kit` tells you which one opens the vault.

`backup`, `import-backup` and `restore-backup` read only the archive passphrase. Use them to move tasks between a vault and an account. An account and a vault cannot share a directory, and a vault cannot sync or use passkeys. Other systems refuse `--vault`. See [vault](src/vault.rs) for the code and the [process test](tests/vault.rs) for the whole workflow.

## Watch and status

[Watch](src/watch.rs) prints the first 20 open tasks and reads one command per line after the password. Try `add NAME` (the rest of the line is the name), `complete ID`, `trash ID`, `restore ID`, `delete ID`, `list`, `status`, `refresh` or `quit`. EOF also ends the watch. For an interactive session, replace the example pipeline's input with `{ printf '%s\n' "$password"; cat; }` and finish with EOF.

Edits through the session update the page automatically. Use `refresh` for changes made by another process. The watch checks expiry while idle. Exiting drops its page, but previously printed rows remain in terminal history.

`status` counts visible fields with conflicts and shows current queue depths. A measured zero differs from `Disabled` for inactive features and `Unavailable` for restricted or unsupported metrics. The last sync result lives only in the process that performed the sync. Check the output of `sync` for that result. A connected device with no attempt in this process reports `Unavailable`. Per-peer pending counts are also unavailable. A local-only workspace reports `Disabled` for both.

## Devices and sync

Each device has its own directory and signs in for itself. Nothing is copied between them. Start a relay in a second terminal with a passphrase in `CANTUS_KEY_PASSPHRASE`. It prints a `client pin`. Pass that key to each device through a trusted channel.

~~~bash
cargo run --locked -p cantus-echo -- serve --db echo.sqlite --keys echo.keys --key-passphrase-env CANTUS_KEY_PASSPHRASE --passkey-domain cantus-tasks.test
~~~

Register once with an invite and save the recovery file outside the workspace, then sign in from every other device. The CLI reads the password on the first line and any second secret on the next. The user defaults to `local`. Change it with `--user NAME` after `--workspace`.

~~~bash
pin=PASTE_THE_CLIENT_PIN
laptop=$(mktemp -d)
phone=$(mktemp -d)
read -rs -p 'Test password: ' password
printf '\n'
on() {
  dir=$1
  shift
  cargo run --quiet --locked -p cantus-tasks -- --workspace "$dir" "$@"
}
invite=$(cargo run --quiet --locked -p cantus-echo -- mint-invite --db echo.sqlite)
kit_dir=$(mktemp -d)
printf '%s\n' "$password" "$invite" |
  on "$laptop" connect 127.0.0.1:7443 "$pin" --register --kit-out "$kit_dir/echo-1"
printf '%s\n' "$password" | on "$phone" connect 127.0.0.1:7443 "$pin"
printf '%s\n' "$password" | on "$laptop" add "Review notes"
printf '%s\n' "$password" | on "$laptop" sync 127.0.0.1:7443 "$pin"
printf '%s\n' "$password" | on "$phone" sync 127.0.0.1:7443 "$pin"
printf '%s\n' "$password" | on "$phone" list
~~~

Only `connect` and `sync` use the network. Everything else works offline until the session from the last sign-in expires. Revocation can stop online operations immediately. A cached offline lease remains usable until its original expiry according to the trusted local clock, even after an online rejection or restart. Only a successful remote sign-in renews it. A failed sync keeps local changes, so run it again. Repeat while it prints `more_pending=true`. A nonzero `quarantined`, `rejected` or `skipped` count means some changes did not arrive.

Records are sealed under a key personal to the account. Give each account its own Octave. Two accounts in one Octave cannot read each other's records and fill each other's quarantine. A different server key is always refused. Check why it changed before moving to a new server as described below.

## Recover an Echo account

`connect --register` saves a private recovery file. With it, a new device can set a new password when the old password or every other device is lost. Pipe the new password first and the path of the current file second. The new file is saved and checked before anything changes.

~~~bash
tablet=$(mktemp -d)
read -rs -p 'New test password: ' new_password
printf '\n'
printf '%s\n' "$new_password" "$kit_dir/echo-1" |
  on "$tablet" recover-echo 127.0.0.1:7443 "$pin" --kit-out "$kit_dir/echo-2"
printf '%s\n' "$new_password" | on "$tablet" connect 127.0.0.1:7443 "$pin"
printf '%s\n' "$new_password" | on "$tablet" sync 127.0.0.1:7443 "$pin"
~~~

- **Guard the whole file.** Anyone holding it can take over the account. Keep it in a password manager or on offline media, away from the devices. An old file stops working on the relay, but with an old copy of the relay database it can still open old data.
- **What changes.** The old password, passkeys, the used file and every online session stop working. Other devices need the new password at their next sync. Their cached offline access ends at its original expiry. `connect` and `sync` mention a recovery for 30 days.
- **What stays lost.** Edits that a lost device never synced are gone.
- **Exit code 5 means the outcome is unknown.** Keep both files and pipe the path of the new one to `reconcile-echo ADDR PIN`. It says whether the change completed, and cancels it if not.
- **If the command fails after the account was created,** the message says so. Run `connect` without `--register`.

## Backup and restore

`backup FILE` writes an encrypted archive under a separate passphrase of at least 12 bytes. The record count includes deletion markers so it can exceed the number of visible tasks. The archive preserves those markers without restoring the deleted task contents. Accounts, passwords and relay access stay behind. No command replaces an existing file.

- Encrypted backups are limited to 64 MiB. Export builds the archive in memory before checking its size.
- `restore-backup FILE --kit-out PATH` creates a new local workspace in an existing empty directory. It verifies every record before the workspace appears. The password on the first line becomes the new local password, and it saves a new recovery kit.
- `import-backup FILE` merges an archive into the current workspace. Newer edits and permanent deletions win. Importing twice changes nothing.

A local or restored workspace cannot connect in place. To move it to an account, run `connect` in a new directory, then `import-backup` and `sync`. Use the same steps after replacing the server. The original workspace stays as it was.

~~~bash
read -rs -p 'Archive passphrase: ' archive_passphrase
printf '\n'
printf '%s\n' "$password" "$archive_passphrase" | on "$workspace" backup tasks.cantus
printf '%s\n' "$password" "$archive_passphrase" | on "$laptop" import-backup tasks.cantus
printf '%s\n' "$password" | on "$laptop" sync 127.0.0.1:7443 "$pin"
~~~

## Governed writes

Run `cargo test --locked -p cantus-tasks --test governed` for the [governed example](tests/governed.rs). It uses the same task model. A forbidden priority change cancels the accompanying trash operation. An allowed batch completes one task and archives another. The test host supplies a trusted policy and an in-memory Score destination. The CLI remains the personal profile.

## Combined workflow

Run `cargo test --locked -p cantus-tasks --test rehearsal` for the [combined workflow](tests/rehearsal.rs). Two devices sync through a relay under different mappings. An editor has one batch denied, crashes after another commits, then delivers its audit event once. A restricted viewer sees only the task assigned to them.

## Local passkeys on Windows

Build with `cargo build --locked -p cantus-tasks`. In a fresh local workspace, save the recovery kit and a task first. Keep the password and kit available. Tasks uses the disposable RP `cantus-tasks.test`. For your own app configure a stable domain you control. Changing the RP makes existing credentials unavailable for that login.

Use these PowerShell commands with your workspace directory in `$workspace` and the existing test password supplied privately in `$password`. Labels are visible in the provider and database.

~~~powershell
$tasks = ".\target\debug\cantus-tasks.exe"
$password | & $tasks --workspace $workspace passkey-add Desk
& $tasks --workspace $workspace --passkey Desk list
& $tasks --workspace $workspace --passkey Desk passkeys
$password | & $tasks --workspace $workspace passkey-remove Desk
~~~

Choose the same provider for creation and two verification prompts, and answer each one within two minutes. Enrolment requires a discoverable ES256 credential, user verification and repeatable PRF output. Try Windows Hello on this device, a compatible security key or a phone via QR. Each `--passkey` command starts a new process without a password. The password still works for local administration.

If interrupted, run `passkeys` with the password first. If the new label is missing, delete only the unused credential for that label and RP in the provider, then retry. Removing a local enrolment leaves the provider entry and other devices alone. Existing open sessions keep their grants until lock or expiry.

## Echo passkeys on Windows

One passkey can sign in to your Echo account from any device, without a username. Follow [Devices and sync](#devices-and-sync) first, because the relay must run with `--passkey-domain cantus-tasks.test`. Set `$address` and `$pin` to its address and client pin, `$laptop` to the first device's directory and `$new` to a fresh one. Use a security key or a phone via QR, since a Windows Hello passkey normally stays on one PC.

~~~powershell
$tasks = ".\target\debug\cantus-tasks.exe"
$password | & $tasks --workspace $laptop passkey-add Phone $address $pin
& $tasks --workspace $new --echo-passkey connect $address $pin
& $tasks --workspace $new --echo-passkey sync $address $pin
& $tasks --workspace $new --echo-passkey list
& $tasks --workspace $new --echo-passkey passkey-add Hello $address $pin
& $tasks --workspace $new --echo-passkey connect $address $pin
& $tasks --workspace $new --echo-passkey passkeys $address $pin
& $tasks --workspace $new --echo-passkey passkey-remove Phone $address $pin
~~~

The second `connect` lets Hello work offline on this PC. Adding a passkey while signed in with another shows four prompts: one to approve the change, one to create the passkey and two to check it.

- **Offline access** belongs to one passkey on one device. It starts at that passkey's last online sign-in there and ends when that sign-in would have. Nothing done offline extends it.
- **Removing a passkey** ends every online session of the account and this device's offline access for it. Another device that used it can still read and write offline until its own access ends. Then delete the credential at its provider.
- **Labels** are encrypted, so the relay can't read them. The provider can.
