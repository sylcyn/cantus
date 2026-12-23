# Security policy

## Report privately

[Report a vulnerability to the maintainers](https://github.com/sylcyn/cantus/security/advisories/new) through GitHub private vulnerability reporting. Please keep sensitive details out of public issues, pull requests and discussions.

Include the affected commit, operating system, crate and enabled features, expected behaviour, observed behaviour and impact. Use synthetic examples. Remove passwords, keys, recovery material, tokens and personal data from any evidence.

## Scope and response

Cantus is in development and has not undergone an independent security audit. Do not deploy it in production. The repository maintainer reviews reports against the current `nightly` branch, coordinates fixes and retesting privately, and agrees disclosure timing with the reporter. There is no guaranteed response time or backport commitment for older builds.

The 0.1.0 development build targets fresh installations on Windows and Linux. WebAssembly is experimental. Please identify whether a report concerns embedded use, shared local IPC, LAN sync, an Echo deployment or an FFI host. See the [trust boundaries and supported configurations](docs/architecture.md#7-starting-a-fresh-workspace).
