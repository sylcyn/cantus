# Cantus

Cantus is a modular Rust framework for building local-first applications with encrypted storage, identity, access control, audit logging and self-hosted synchronization.

| To | Read |
| --- | --- |
| Build or change an app, such as saving tasks offline | [/cantus](skills/cantus/SKILL.md) |
| Plan an upgrade or review an app without editing it | [/maestro](skills/maestro/SKILL.md) |
| Add audit logging to a write | [/cantus audit](skills/cantus/SKILL.md) |
| Check whether audit delivery survived a restart | [/maestro audit](skills/maestro/SKILL.md) |

Start with the requested outcome. Use automatic mode unless a mode is specified. If slash commands are unavailable, open the linked file directly. Load only the references needed for the current task.

## Repository development

Keep all packages at `0.1.0` until the maintainer requests a change. Identify builds by commit and skip release tags. Start each independent run with a fresh database. Update initial schemas directly without adding migrations for earlier development builds. Preserve data across restarts within a test scenario and leave existing user databases untouched.
