# pgwire

Zero-dependency pure-Go standard-library PostgreSQL wire protocol v3 mini-driver,
4-operation atomic CAS storage interface (`cas.Store`: `Get`, `BatchGet`,
`CompareAndSwap`, `FenceLease`), crash-safe fsync WAL+CRC32C backend,
single-RTT Postgres CAS backend, and out-of-process `casd` RPC service.

## Invariant
`go list -m all` MUST output only `github.com/WillBeebe/pgwire` (zero external dependencies).
