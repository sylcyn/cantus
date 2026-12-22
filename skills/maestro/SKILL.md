---
name: maestro
description: Plan or assess a Cantus application against its goals, architecture, compatibility, performance evidence, operational controls and release criteria. Use for read-only review or an implementation plan.
---

# Maestro

Use `/maestro [mode] <task>` or state the decision in plain language. Start read-only. Write a plan or report when requested. A review does not authorise implementation, commits, publication or deployment.

## Choose the next step

Default to `auto`. Infer the decision from the current request. For a new app, start with `plan`. For “are we on track?”, compare the current milestone with evidence in `health`. If there is no task or the goal is unclear, ask which outcome matters. Use `audit` for security questions. Check a plan against the [current limits](../cantus/SKILL.md#current-limits).

| Mode | Decision | Read |
| --- | --- | --- |
| `plan` | What should be built next and how will it be accepted? | [Planning](references/planning.md) |
| `architecture` | Which components own identity, storage and delivery? | [Planning](references/planning.md) |
| `review` | Does this implementation meet its stated requirements? | [Review](references/review.md) |
| `audit` | What evidence supports the documented controls and operating assumptions? | [Review](references/review.md) |
| `compatibility` | Which versions, formats and hosts can work together? | [Review](references/review.md) |
| `performance` | What do measurements show against a target? | [Review](references/review.md) |
| `health` | Which milestones are complete, drifting or blocked? | [Review](references/review.md) |
| `release` | Is this revision ready for its intended audience? | [Review](references/review.md) |

Prefer an explicit mode for this task. `auto` restores inference. Re-evaluate when the goal changes. For a mixed request, sequence only the relevant checks and reuse evidence. For example, “plan a schema change and check older clients” combines `plan` and `compatibility`. When the user asks to implement a change, switch to [Cantus](../cantus/SKILL.md) for that work. Never infer permission to fix findings from a request to assess them.

If slash commands are unavailable, open this file directly. For an upgrade, plan first and then check compatibility against named reader and store versions. For “Are we on track?” stay in health mode. A missing measurement is unverified. For “Check audit delivery” inspect restart and acknowledgement evidence. To add logging switch to [Cantus](../cantus/SKILL.md).

Return the decision first, then the evidence, open questions and smallest useful next step. Separate observations from recommendations. Mark unavailable evidence as unverified.
