# Review a Cantus application

Identify the app revision, resolved Cantus version, enabled features and target. Use the application's plan or stated requirements. If no plan exists, state the scope used. Inspect the relevant source, configuration and tests before drawing conclusions.

| Mode | Evidence to compare |
| --- | --- |
| `review` | Trace the requested behavior through the public API to a caller and test. Cite file paths and outcomes. |
| `audit` | Compare documented identity scope, policy enforcement, audit delivery, checkpoints and restore expectations with configuration and test results. State the limits of internal readiness checks. |
| `compatibility` | Identify builds by commit. Use a fresh store per independent run. Test reopening it within the same run and check that clients and relay use the same commit. Only require upgrades when the application specifies a compatibility target. See [changelog](../../../CHANGELOG.md). |
| `performance` | Compare the same workload, dataset, features and hardware. Report the sample size, latency distribution and memory when measured. Identify missing baselines. |
| `health` | Map milestone acceptance criteria to delivered behavior, test evidence and outstanding decisions. Identify scope drift and the next dependency. |
| `release` | Match build and test evidence to the exact revision. Check test-only features, platform coverage, compatibility notes and open assurance work. |

For mapped entities, compare scans, indexed filters and watched pages with a missing field and an explicit null. Check policies against logical names. Reopen using the physical names after an unrelated edit and check optional values, unknown fields and absent defaults. See the [Tasks fixture](../../../examples/tasks/tests/mapping.rs) and [operation count check](../../../crates/cantus/src/session/mapping_tests.rs).

Use the consuming project's own checks first. For the library itself, select relevant [verification commands](../../../README.md#verify). A passing library test alone cannot establish app behavior. Record checks skipped and why. Keep synthetic fixtures separate from user stores.

Trace the [combined workflow](../../../examples/tasks/tests/rehearsal.rs) across both mappings, reconnect, denial, interrupted delivery, lock and the restricted view. With verification in scope, run the rehearsal from a disposable checkout. Expect a single delivery after restart and no hidden rows for the viewer. For a strictly read-only request inspect existing results instead.

~~~sh
cargo test --locked -p cantus-tasks --test rehearsal
~~~

For release review, identify one clean commit and use the [target matrix](../../../docs/architecture.md#targets-and-build-profiles). Record the actual binary version and hash. Separate experimental Node evidence from browser support.

Number findings from most to least severe. Report each important result as **met**, **gap**, **blocked** or **unverified**. Include the expected outcome, observed evidence, impact and next check. Highlight decisions that change the release recommendation. Avoid numerical security scores and independent audit claims.
