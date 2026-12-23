# Work with Cadence data

Start with the closest working example in the selected checkout.

| Task | Read |
| --- | --- |
| Save, query, trash or permanently delete typed records | [Tasks commands](../../../examples/tasks/src/commands.rs) and [field mapping](../../../examples/tasks/src/task.rs) |
| Keep an ordered page current | [Tasks watch](../../../examples/tasks/src/watch.rs) and [governed changes](../../../examples/tasks/tests/governed.rs) |
| Map fields, query, index or batch edits | [Typed entities](../../../crates/cantus-cadence/examples/typed_entities_and_queries.rs) |
| Preserve simultaneous text edits | [Offline notes](../../../crates/cantus-cadence/examples/offline_collab_notes.rs) |
| Search, export or restore records | [Search and archives](../../../crates/cantus-cadence/examples/search_backup_and_gfs.rs) |

Decide which concurrent edits must survive. Keep ordinary fields and collaborative text distinct. For direct Cadence integration, use change hooks for notifications and rerun the query when its results may have changed. Treat JSON exports as readable data.

Register one [descriptor](../../../examples/tasks/src/task.rs) per mapped collection with `app.register_schema(Task::schema()?)?` before login on each open. Without a descriptor the existing names apply. Use logical names in queries, `index_field::<Task>("title")`, watches and policies. `stored_as("name")` keeps the physical key. `default_if_missing(false)` applies only to absent cells. Declare optional fields with `.optional("due")` and `Option<T>`. Load before editing to preserve untouched defaults.

Finish a declarative query with `take(n).into_watch_plan()?` and subscribe on the active session. Each session or vault supports 32 watches with pages of 1–256 rows. Apply the initial reset, then poll after edits and while idle. Remove, upsert and reorder on a delta. Call `refresh` if generations diverge or another process writes. On any poll error clear the view. Close or drop unused handles.

~~~sh
cargo test --locked -p cantus --all-features --lib data::watch
cargo test --locked -p cantus-tasks --test mapping
cargo test --locked -p cantus-cadence --features sqlite --test entity_and_query_suite
~~~

With `cantus/sqlite`, use `session.backup`, `Cantus::restore_into_empty` and `session.import_backup` with a separate `Protection` passphrase. Restore creates a new local identity. To reach an Echo account, connect a fresh store and import the archive there. The [device test](../../../examples/tasks/tests/devices.rs) covers all three.

Permanent deletion takes two steps, `soft_delete` then `shred`. Archives made earlier still contain the record.

To reset a forgotten local password, call `App::recover` with the recovery kit. Reserve a new `RecoveryKitFile` outside the workspace before rotation. Save the replacement there and confirm it. Tasks requires `--kit-out PATH`. Restoring an archive also returns a new kit. A vault has its own kit, see [no account](start.md#no-account). For an Echo account use `Replica::recover_with_kit` with an `EchoRecoveryKit` and a fresh `EchoKitFile`, then `login_remote`. After `Error::OutcomeUnknown`, keep both files and call `reconcile_recovery` with the new one. The [device test](../../../examples/tasks/tests/devices.rs) shows both. See the [kit test](../../../examples/tasks/tests/workflow.rs). Confirm who holds the recovery material without requesting its contents. Exercise a synthetic round trip first.

~~~sh
cargo run --locked -p cantus-cadence --example search_backup_and_gfs
~~~

Keep encrypted facade archives within `MAX_ARCHIVE_BYTES` (64 MiB). Export assembles the archive in memory. For `ArchiveTooLarge`, use a smaller archive. For `Recovery`, verify the source, scope and passphrase separately. Use `Cantus::restore_into_empty` for a new local account or `Session::import_backup` to merge into an existing personal SQLite workspace. Follow [Tasks recovery](../../../examples/tasks/src/workspace.rs). Expect the original task after restart, a new kit on restore and permanent deletions to stay hidden.

~~~sh
cargo test --locked -p cantus-tasks --test workflow recovery_kit
~~~

For a mapping change, edit an unrelated field and reopen with the same build to compare retained values. Only test older versions when the application requires it. For sync, check both replicas after reconnection. For backups, restore into a fresh store before relying on the archive.
