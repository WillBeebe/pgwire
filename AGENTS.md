# AGENTS.md — `pgwire`

`pgwire` (`github.com/WillBeebe/pgwire`) is the zero-dependency PostgreSQL wire protocol v3 mini-driver, 4-operation atomic `cas.Store` contract, WAL+CRC32C backend, PostgreSQL backend, and `casd` RPC daemon for Catena.

## Language & Tooling Policy (Go + Fari Only — No New Python)

- **Zero new Python:** Never create `.py` files or inline `python3` blocks in scripts, CI workflows, Makefiles, or tests.
- **Zero external Go dependencies:** Keep `go.mod` free of `require` directives and keep no `go.sum` file (enforced by `deps_test.go`). Packages may import only the Go standard library and `github.com/WillBeebe/pgwire/...`.
- **Fari 5 generated packages:** Pure protocol, codec, auth-parsing, and CAS/fencing logic lives in `*/internal/fari*/*.fari` (`auth/internal/fariauth`, `cas/internal/faricas`, `driver/internal/faridriver`, `oids/internal/farioids`, `wire/internal/fariwire`). Never hand-edit generated `fari*.go` files; recompile with:
  ```sh
  faric check -experimental-app <dir>/<name>.fari
  faric app -experimental-app -profile go -o <dir>/<name>.go <dir>/<name>.fari
  ```
- **Fail-closed caps & `Try*` wrappers:** Always use `Try*` entrypoints on untrusted input, never discard errors, never silently truncate on overflow/concat failure, and avoid signed-to-unsigned casts on untrusted integers.

## Build & Verification

```sh
go list -m all
go vet ./...
go build ./...
go test -race -count=1 ./...
```
