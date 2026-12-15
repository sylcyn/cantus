# Multi-Language Bindings

Language wrappers in this directory consume the single unified native binary built by `crates/cantus-ffi`:

* `dotnet/` — NuGet package (`Cantus`) using P/Invoke + `SafeHandle`
* `typescript/` — npm package (`@cantus/sdk`) with subpath exports (`/clef`, `/fermata`, `/cadence`, `/keysig`)
* `python/` — PyPI wheel (`cantus`)
* `go/` — Go module (`cantus`)
* `java/` — Maven/Gradle package (`dev.cantus:cantus`) using Java 22+ FFM
