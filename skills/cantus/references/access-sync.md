# Control access and sync

Identify the action, principal and workspace. Follow only the path relevant to the task.

- **Keysig.** Use the [policy example](../../../crates/cantus-keysig/examples/dynamic_policy_gate.rs). The application enforces the decision before returning data or committing a mutation. Test a denial as well as an allowance.
- **Score.** Use the [audit example](../../../crates/cantus-score/examples/audit_logging_and_retention.rs). Distinguish queue acceptance from durable delivery. Check flush errors and dropped counts where applicable. Keep a trusted external checkpoint if rollback detection is required.
- **Echo.** Use the [restart example](../../../crates/cantus-echo/examples/full_stack_echo.rs) and [live tests](../../../crates/cantus-echo/tests/live_echo_suite.rs). Use a trusted server identity and scoped invite. Check partial progress and quarantine in the sync summary. The example shares a session and key between simulated devices.

Run the matching check. Echo needs local TCP.

~~~sh
cargo test --locked -p cantus-keysig --test policy_suite
cargo test --locked -p cantus-score --features sqlite --test audit_suite
cargo run --locked -p cantus-echo --example full_stack_echo
~~~

Verify the requested outcome in the consuming app too. A relay restart should preserve the intended identity and recover the synthetic task. Keep tokens and sensitive payloads out of diagnostic output.
