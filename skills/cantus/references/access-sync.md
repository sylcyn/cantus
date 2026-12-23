# Control access and sync

Identify the action, principal and workspace. Follow only the path relevant to the task.

Enable `cantus/governance` and start with [governed Tasks](../../../examples/tasks/tests/governed.rs). The host authenticates policy snapshots and provisions one synchronous Score logger per stable destination ID. Use `login_governed` for every protected path. The personal profile and raw keys bypass local policy.

Use collection actions such as `tasks:read`, `tasks:create`, `tasks:update`, `tasks:trash` and `tasks:restore`. Map ownership as `owner: UserId`. Changed fields use logical names. For example, deny `changed.title=true` even when Tasks stores the title as `name`. Ownership must come from stored data and cannot use a virtual default. A transaction supports one change per ID and up to 64 records. Filtered pages use a zero-based offset.

Receipts describe the commit. `NoChange` queues nothing. `Pending` means committed with queued delivery. Only persistent stores survive restarts. A flush records sink acceptance and retention depends on the sink. Keep one dispatcher per workspace. Use `backlog`, `flush_audit(limit)` and `retry_audit(transaction_id)`. Capacity counts outstanding destinations. Each encrypted intent stays until its destination acknowledges it. Preserve destination IDs and resume persistent Score chains after restart. Delivery is at least once. Deduplicate on `event_id` at the destination. Check `attempt_failed()` separately for login and denial logging.

Grant `workspace:status` on resource type `workspace` to inspect workspace metrics. Flush and retry require both that permission and `workspace:audit:deliver`. Without `workspace:status`, `status()` still counts visible conflicted fields. Check `last_sync` separately from current quarantine and purge counts. `more_pending` refers to the next pull. A policy revision triggers a watch reset even when no records changed.

- **Keysig.** Use the [policy example](../../../crates/cantus-keysig/examples/dynamic_policy_gate.rs). The application enforces the decision before returning data or committing a mutation. Test a denial as well as an allowance.
- **Score.** Use the [audit example](../../../crates/cantus-score/examples/audit_logging_and_retention.rs). Register each additional trusted signer with `with_trusted_signer` before resuming or compacting a chain. Distinguish queue acceptance from durable delivery. Check flush errors and dropped counts where applicable. Keep a trusted external checkpoint if rollback detection is required.
- **Echo through the facade.** Follow [Tasks devices](../../../examples/tasks/README.md#devices-and-sync) with `cantus/echo`. Call `replica()`, then `enroll` once with an invite and `login_remote` on every device. Use `login_offline` without a network. The cached lease survives online rejection until its original expiry on the trusted local clock. `sync` needs a remote login. Repeat it while `more_pending` is true. On `RelayUnavailable`, reconnect with the same pin. For `RelayIdentity`, stop and verify the endpoint and server key out of band. Reauthenticate on expiry or authentication failure. Check configuration on other relay rejections. Pin the full server key and refuse a changed one. Each account has its own keys and its own log on the relay. Accounts can share an Octave, but not records. Governed sessions cannot sync. Move records into a governed workspace with an archive, as the [combined workflow](../../../examples/tasks/tests/rehearsal.rs) does. Policy limits the governed session only. The store underneath still holds every record.
- **Direct Echo integration.** Use the [restart example](../../../crates/cantus-echo/examples/full_stack_echo.rs) and [live tests](../../../crates/cantus-echo/tests/live_echo_suite.rs). Use a trusted server identity and scoped invite. Check partial progress and quarantine in the sync summary. The example shares a session and key between simulated devices.

For delivery, follow the [interrupted editor](../../../examples/tasks/tests/rehearsal.rs). Commit the permitted batch, restart before delivery, flush and check that a second flush has nothing left. A successful queue insertion alone cannot prove delivery.

Run the matching check. Echo needs local TCP.

~~~sh
cargo test --locked -p cantus-tasks --test governed
cargo test --locked -p cantus-tasks --test devices
cargo test --locked -p cantus-tasks --test rehearsal
cargo test --locked -p cantus --all-features --lib
cargo test --locked -p cantus-keysig --test policy_suite
cargo test --locked -p cantus-score --features sqlite --test audit_suite
cargo run --locked -p cantus-score --example audit_logging_and_retention
cargo run --locked -p cantus-echo --example full_stack_echo
~~~

Verify the requested outcome in the consuming app too. A relay restart should preserve the intended identity and recover the synthetic task. Keep tokens and sensitive payloads out of diagnostic output.
