# Work with Cadence data

Start with the closest working example in the selected checkout.

| Task | Read |
| --- | --- |
| Save, query, complete or trash typed records on nightly | [Tasks commands](../../../examples/tasks/src/commands.rs) and [field mapping](../../../examples/tasks/src/task.rs) |
| Keep an ordered page current on nightly | [Tasks watch](../../../examples/tasks/src/watch.rs) and [governed changes](../../../examples/tasks/tests/governed.rs) |
| Map fields, query, index or batch edits | [Typed entities](../../../crates/cantus-cadence/examples/typed_entities_and_queries.rs) |
| Preserve simultaneous text edits | [Offline notes](../../../crates/cantus-cadence/examples/offline_collab_notes.rs) |
| Search, export or restore records | [Search and archives](../../../crates/cantus-cadence/examples/search_backup_and_gfs.rs) |

Decide which concurrent edits must survive. Keep ordinary fields and collaborative text distinct. Use existing change hooks for notifications in 1.4 and rerun the query when its results may have changed. Treat JSON exports as readable data.

On nightly, finish a declarative query with `take(n).into_watch_plan()?` and subscribe on the active session. Each session supports 32 watches with pages of 1–256 rows. Apply the initial reset, then poll after edits and while idle. Remove, upsert and reorder on a delta. Call `refresh` if generations diverge or another process writes. On any poll error clear the view. Close or drop unused handles.

~~~sh
cargo test --locked -p cantus --all-features --lib session::watch
cargo test --locked -p cantus-cadence --features sqlite --test entity_and_query_suite
~~~

For recovery, distinguish restoring an archive from recovering an identity. Confirm who holds the recovery material without requesting its contents. Exercise a synthetic round trip first.

~~~sh
cargo run --locked -p cantus-cadence --example search_backup_and_gfs
~~~

For a mapping change, edit an unrelated field and reopen with the same build to compare retained values. Only test older versions when the application requires it. For sync, check both replicas after reconnection. For backups, restore into a fresh store before relying on the archive.
