# Review a Cantus application

Identify the app revision, resolved Cantus version, enabled features and target. Use the application's plan or stated requirements. If no plan exists, state the scope used. Inspect the relevant source, configuration and tests before drawing conclusions.

| Mode | Evidence to compare |
| --- | --- |
| `review` | Trace the requested behavior through the public API to a caller and test. Cite file paths and outcomes. |
| `audit` | Compare documented identity scope, policy enforcement, audit delivery, checkpoints and restore expectations with configuration and test results. State the limits of internal readiness checks. |
| `compatibility` | Compare supported client versions, data formats, ABI and targets against [release notes](../../../CHANGELOG.md) and [installation guidance](../../../docs/architecture.md#7-installing-the-140-preview). Separate opening older data from downgrading a database. |
| `performance` | Compare the same workload, dataset, features and hardware. Report the sample size, latency distribution and memory when measured. Identify missing baselines. |
| `health` | Map milestone acceptance criteria to delivered behavior, test evidence and outstanding decisions. Identify scope drift and the next dependency. |
| `release` | Match build and test evidence to the exact revision. Check test-only features, platform coverage, compatibility notes and open assurance work. |

Use the consuming project's own checks first. For the library itself, select relevant [verification commands](../../../README.md#verify). A passing library test alone cannot establish app behavior. Record checks skipped and why. Keep synthetic fixtures separate from user stores.

Report each important result as **met**, **gap**, **blocked** or **unverified**. Include the expected outcome, observed evidence, impact and next check. Highlight decisions that change the release recommendation. Avoid numerical security scores and independent audit claims.
