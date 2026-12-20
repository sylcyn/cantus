# Multi-Language Bindings

Language wrappers in this directory consume the single unified native binary built by `crates/cantus-ffi`:

* `dotnet/` — NuGet package (`Cantus`) using P/Invoke + `SafeHandle`
* `typescript/` — npm package (`@cantus/sdk`) with subpath exports (`/clef`, `/fermata`, `/cadence`, `/keysig`)
* `python/` — PyPI wheel (`cantus`)
* `go/` — Go module (`cantus`)
* `java/` — Java package (`cantus`) using OpenJDK 25 FFM

## Locating the native library

The loaders never ask the operating system to search for the library by name, so the current
directory, `PATH`, and `LD_LIBRARY_PATH` play no part at run time. A missing library is an error.

| Binding | Where the library is loaded from |
| :--- | :--- |
| .NET | `<AppContext.BaseDirectory>/`, then `<AppContext.BaseDirectory>/runtimes/<rid>/native/` |
| Python | The `cantus` package directory (next to `__init__.py`) |
| Java | The class-path root directory `CantusNative` was loaded from, or the directory containing its jar |
| Go (Windows) | The directory of the running executable (`cantus_ffi.dll`) |
| Go (Linux/macOS) | Linked through cgo at build time: `target/release` is searched before `target/debug`; pass `CGO_LDFLAGS="-L<dir>"` to link an installed copy. The platform's dynamic loader resolves it at run time. |
| TypeScript | The caller reads `cantus_ffi.wasm` and passes the bytes to `loadWasmBridge` |

### `CANTUS_NATIVE_LIB` (development override)

For .NET, Python, Java, and Go on Windows, setting `CANTUS_NATIVE_LIB` replaces the locations above
with one explicit file. It exists so tests and local builds can point at `target/release`:

* The value must be an **absolute path** to the library file. A relative value is rejected with an
  error; it is never resolved against the current directory.
* Whoever can set this variable for a process decides which native code that process loads. Do not
  set it in production environments.

## Releasing handles

Every object that owns a native handle must be closed (`Dispose` in .NET, `close()` or a `with`
block in Python, `Close()` in Go, `close()` / try-with-resources in Java, `dispose()` in
TypeScript). Closing is what frees the native object and wipes its key material at a known time.
Each binding also registers a finalizer (`SafeHandle`, `__del__`, `runtime.SetFinalizer`,
`java.lang.ref.Cleaner`, `FinalizationRegistry`) that frees a handle whose owner was garbage
collected without being closed. That is a safety net only: the runtimes do not promise when, or
whether, a finalizer runs.

## Detecting a test build

The native library can be compiled with the Cargo feature `fast-test-kdf`, which lets callers opt
into weak password-hashing parameters for test suites. Such a build appends ` [fast-test-kdf]` to
the string returned by `cantus_version_info_string` (`VersionInfoString` / `version_info_string`
in the bindings); a production build never does. Check for the marker at start-up if a deployment
must refuse test builds.

## Registering on an Echo relay

A relay is invite-only by default. `RegisterUser` / `register_user` / `registerUser` without an
invite succeeds only where the relay admits the registration without one: open self-registration
into an Opus that does not exist yet (what the in-process test server allows), or member
registration when the relay enables it. To join an existing Octave, or to register on an
invite-only relay, pass the single-use 32-byte invite:

| Binding | Register with an invite | Mint one on an in-process server |
| :--- | :--- | :--- |
| .NET | `EchoClient.RegisterUser(..., invite)` / `RegisterUserAsync(..., invite: ...)` | `EchoServer.IssueRegistrationInvite` |
| Python | `EchoClient.register_user(..., invite=...)` | `EchoServer.issue_registration_invite` |
| Go | `EchoClient.RegisterUserWithInvite` | `EchoServer.IssueRegistrationInvite` |
| Java | `EchoClient.registerUser(..., invite, nowMs)` | `EchoServer.issueRegistrationInvite` |

For a standalone relay the operator mints invites with `cantus-echo mint-invite`. The TypeScript
WASM binding has no network client.

## Policy and sync behaviour

* `AddRolePolicy` / `add_role_policy` / `addRolePolicy` fails with `InvalidArgument` when the
  policy id is already in use. An existing policy is never replaced.
* The Cadence sync calls repeat the sync while more remote ops are pending (at most 64 rounds per
  call) and return the summed pushed / applied counts.
