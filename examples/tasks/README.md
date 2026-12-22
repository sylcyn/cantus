# Cantus Tasks

A single-user, offline CLI. It depends only on `cantus` with the `sqlite` feature. Use disposable data on a local filesystem that supports hard links. There is no password recovery, relay or audit delivery.

Run `cargo run --locked -p cantus-tasks -- --help` from the repository root to explore the commands. This Bash example reads a password silently once and pipes it to each process. Use a long, mixed-case test password with digits and punctuation. Task arguments and list output are visible to your shell.

~~~bash
workspace=$(mktemp -d)
read -rs -p 'Test password: ' password
printf '\n'
tasks() {
  printf '%s\n' "$password" | cargo run --quiet --locked -p cantus-tasks -- --workspace "$workspace" "$@"
}
tasks init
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

The directory defaults to the current directory. Only `init` creates `tasks.sqlite`. Each command reads one password line from redirected stdin. `add` prints the committed ID. `list` shows open tasks by descending priority, breaking ties by ID. `--all` includes completed tasks. `--trash` shows only trashed tasks. Restoring preserves completion. An empty list prints `No tasks.` and succeeds. Exit codes are 1 for workspace errors, 2 for input errors, 3 for a missing task or wrong state and 4 for failed login.

Tasks registers [one schema](src/task.rs) on each open. Use `title` in Rust, queries and policies. The stored key remains `name`. A missing `done` reads as `false` until explicitly changed. The [mapping test](tests/mapping.rs) reopens the same SQLite workspace through both views and checks that unrelated edits preserve due dates and unknown fields.

Start with [main](src/main.rs) for the workspace lifecycle, [task](src/task.rs) for field mapping, [commands](src/commands.rs) for typed reads and writes, and [cli](src/cli.rs) for input and errors. Run `cargo test --locked -p cantus-tasks` for the [process test](tests/workflow.rs).

## Watch and status

[Watch](src/watch.rs) prints the first 20 open tasks and reads one command per line after the password. Try `add NAME` (the rest of the line is the name), `complete ID`, `trash ID`, `restore ID`, `list`, `status`, `refresh` or `quit`. EOF also ends the watch. For an interactive session, replace the example pipeline's input with `{ printf '%s\n' "$password"; cat; }` and finish with EOF.

Edits through the session update the page automatically. Use `refresh` for changes made by another process. The watch checks expiry while idle. Exiting drops its page, but previously printed rows remain in terminal history.

`status` counts visible fields with conflicts and shows current queue depths. A measured zero differs from `Disabled` for inactive features and `Unavailable` for restricted or unsupported metrics.

## Governed writes

Run `cargo test --locked -p cantus-tasks --test governed` for the [governed example](tests/governed.rs). It uses the same task model. A forbidden priority change cancels the accompanying trash operation. An allowed batch completes one task and archives another. The test host supplies a trusted policy and an in-memory Score destination. The CLI remains the personal profile.
