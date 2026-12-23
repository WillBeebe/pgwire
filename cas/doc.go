// Package cas defines the 4-operation atomic compare-and-swap storage
// interface (Store: Get, BatchGet, CompareAndSwap, FenceLease), shared types,
// sentinel errors, and the RunStoreConformance behavioral verification suite.
//
// All Store implementations MUST enforce:
//   - Defensive copy semantics for Entry.Value and CASRequest.Value byte slices.
//   - Monotonic versioning starting at 1 on insert (ExpectedVersion == 0).
//   - Monotonic fencing epochs per key that reject stale writers with ErrFenced.
//   - Pure Go standard library imports only (zero external dependencies).
package cas
