# Plan a Cantus application

Read the consumer's manifest, current milestone and existing decisions first. Use `planning/cantus.md` if the application already has one. Keep the plan in the response unless the user wants a file. Check the [library map](../../../README.md#choose-a-library) for the version in use.

## Architecture

Trace one action, such as editing a task offline and reconnecting. For each boundary identify the owner, stored state, failure behavior and evidence needed.

| Decision | Question to resolve |
| --- | --- |
| Identity | No account (a vault), embedded Clef, shared IPC or remote identity? Which apps and OS accounts trust one another? |
| Storage | Which records persist locally? How are concurrent edits, old records and restore handled? |
| Sync | Which devices work offline? Which metadata is visible to Echo? |
| Access | Where does the application enforce Keysig decisions? What happens when policy is stale? |
| Audit | Which actions require durable delivery? Who retains the independent checkpoint? |

A local workspace cannot connect to Echo in place. Plan for a fresh connected store and an archive import. Skip unused integrations. Record missing assumptions that change the design. Check the [review boundaries](../../../docs/architecture.md#review-boundaries) before promising behavior.

## Plan

Start with one executable workflow. For each milestone state the prerequisite, user-visible result, relevant public API, observable acceptance test and failure or recovery case. Mark proposed interfaces separately from APIs available today.

For example, a persistence milestone passes when a second process reopens the same task and failed login leaves the store unchanged. Identify the first test that can demonstrate it.

For a concrete acceptance test, read [Tasks recovery](../../../examples/tasks/tests/devices.rs). A fresh target must restore visible content and preserve deletion markers. Plan a separate test for account recovery. State which combinations are untested.

If asked to maintain a plan, retain existing decisions and record the app goal, version, enabled features, current milestone, acceptance evidence and unresolved choices. Keep credentials and real user records out of the plan.
