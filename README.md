# pgwire

Zero-dependency pure-Go standard-library PostgreSQL wire protocol v3 mini-driver, 4-operation atomic CAS storage interface (`cas.Store`), crash-safe WAL+CRC32C backend, single-RTT PostgreSQL backend, and out-of-process `casd` RPC daemon.

## Package Architecture

| Package | Purpose |
| --- | --- |
| `github.com/WillBeebe/pgwire` | Root module & zero-dependency enforcement tests (`deps_test.go`) |
| `wire` | PG v3 message framing, frontend/backend encoding & decoding |
| `auth` | TLS negotiation (`SSLDisable`..`SSLVerifyFull`), `SCRAM-SHA-256`, and MD5 |
| `oids` | PostgreSQL OID constants and text/binary value codecs |
| `driver` | `database/sql/driver` implementation registered as `"pgwire"` |
| `cas` | 4-operation `cas.Store` contract, sentinel errors, and `RunStoreConformance` |
| `cas/mem` | Thread-safe in-memory `cas.Store` (`mem.New`) |
| `cas/wal` | Crash-safe fsync WAL+CRC32C `cas.Store` (`wal.OpenCASStore`) |
| `cas/pg` | Single-RTT pipelined PostgreSQL v3 `cas.Store` (`pg.Open`, `EnsureSchema`) |
| `cas/rpc` | Framed TCP / Unix socket RPC `Server` and `Client` (`cas.Store`) |
| `cmd/casd` | Out-of-process CAS RPC daemon supporting `mem`, `wal`, and `pg` backends |

## 4-Operation `cas.Store`

`cas.Store` provides atomic compare-and-swap and fencing semantics with defensive byte-slice copy guarantees:

- `Get(ctx, key) (Entry, error)` — returns the current entry or `cas.ErrNotFound`.
- `BatchGet(ctx, keys) (map[string]Entry, error)` — fetches existing keys in one call (missing keys omitted).
- `CompareAndSwap(ctx, CASRequest) (Entry, error)` — inserts (`ExpectedVersion == 0` -> `Version == 1`) or updates (`ExpectedVersion > 0`) atomically while enforcing monotonic fencing epochs and active lease tokens (`ErrCASMismatch`, `ErrFenced`, `ErrInvalidLease`).
- `FenceLease(ctx, FenceRequest) (Lease, error)` — atomically advances a key's epoch to `max(currentEpoch+1, MinEpoch)` and issues a TTL-bounded lease token.

## `cmd/casd` Backends

`casd` serves `cas/rpc` over `-listen` (TCP), `-unix` (Unix domain socket), or both, with graceful drain on `SIGINT`/`SIGTERM` (`-shutdown-timeout`, default `5s`):

- **`mem`** — ephemeral in-memory store:
  ```sh
  go run ./cmd/casd -listen 127.0.0.1:7070 -backend mem
  ```
- **`wal`** — durable fsync WAL+CRC32C store (`-wal-dir` required):
  ```sh
  go run ./cmd/casd -unix /tmp/casd.sock -backend wal -wal-dir /var/lib/casd/wal
  ```
- **`pg`** — single-RTT PostgreSQL v3 store (`-pg-addr` required; supports `-pg-user`, `-pg-password`, `-pg-database`, `-pg-table`, `-pg-sslmode`, `-pg-ensure-schema`):
  ```sh
  go run ./cmd/casd -listen 127.0.0.1:7070 -backend pg \
    -pg-addr 127.0.0.1:5432 -pg-user postgres -pg-database cas \
    -pg-table cas_entries -pg-sslmode prefer -pg-ensure-schema
  ```

## Verification

All packages import only the Go standard library and `github.com/WillBeebe/pgwire/...` (`go.mod` has zero `require` directives and no `go.sum` file):

```sh
go list -m all
go vet ./...
go build ./...
go test -race -count=1 ./...
```
