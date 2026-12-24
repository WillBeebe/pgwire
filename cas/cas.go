package cas

import (
	"context"
	"time"

	"github.com/WillBeebe/pgwire/cas/internal/faricas"
)

// Store defines the 4-operation atomic compare-and-swap storage contract.
// All methods must be safe for concurrent use by multiple goroutines and
// preserve defensive copy semantics on byte slices.
type Store interface {
	// Get retrieves the current Entry for key, or returns ErrNotFound if absent.
	Get(ctx context.Context, key string) (Entry, error)

	// BatchGet retrieves entries for all existing keys in keys. Missing keys are
	// omitted from the returned map without error. If keys is empty, an empty
	// non-nil map is returned. If any key in keys is invalid, ErrInvalidKey is
	// returned.
	BatchGet(ctx context.Context, keys []string) (map[string]Entry, error)

	// CompareAndSwap atomically validates fencing/lease state and ExpectedVersion
	// for req.Key, then stores a defensive copy of req.Value and increments Version.
	//
	// ExpectedVersion == 0 inserts the key only if it does not currently exist
	// (returning Version == 1 on success, or ErrCASMismatch if it exists).
	// ExpectedVersion > 0 updates the key only if its current Version matches
	// ExpectedVersion (returning ErrCASMismatch if absent or different).
	//
	// Fencing and lease rules (evaluated before ExpectedVersion):
	//   - If req.FenceEpoch > 0 and req.FenceEpoch < keyEpoch, returns ErrFenced.
	//   - If req.FenceEpoch == 0 and req.LeaseToken == "" and keyEpoch > 0, returns ErrFenced.
	//   - If a lease has been issued for req.Key via FenceLease:
	//       * req.LeaseToken must match the active lease's Token and not be expired,
	//         otherwise returns ErrInvalidLease.
	//       * If req.FenceEpoch > 0 and req.FenceEpoch != activeLease.Epoch,
	//         returns ErrInvalidLease (when >) or ErrFenced (when <).
	//   - If no lease has been issued for req.Key and req.LeaseToken != "",
	//     returns ErrInvalidLease.
	//   - If no lease has been issued and req.FenceEpoch >= keyEpoch > 0 (or
	//     req.FenceEpoch > 0 on an unfenced key), keyEpoch advances to req.FenceEpoch
	//     upon commit.
	CompareAndSwap(ctx context.Context, req CASRequest) (Entry, error)

	// FenceLease atomically advances the monotonic fencing epoch for req.Key to
	// max(currentEpoch+1, req.MinEpoch) and grants a new Lease with a unique Token
	// expiring after req.TTL. All prior lease tokens and lower epochs for req.Key
	// are immediately invalidated.
	//
	// FenceLease does not create a KV entry if none exists (Get continues to
	// return ErrNotFound until CompareAndSwap inserts one). If an entry already
	// exists, its Epoch is updated to the granted epoch while preserving Key,
	// Value, Version, and UpdatedAt.
	FenceLease(ctx context.Context, req FenceRequest) (Lease, error)
}

// Entry represents a stored versioned value and its current fencing epoch.
type Entry struct {
	Key       string
	Value     []byte
	Version   uint64
	Epoch     uint64
	UpdatedAt time.Time
}

// Clone returns a defensive copy of e with an independent Value slice.
func (e Entry) Clone() Entry {
	e.Value = CloneBytes(e.Value)
	return e
}

// CASRequest describes an atomic compare-and-swap mutation against Key.
type CASRequest struct {
	Key             string
	ExpectedVersion uint64
	Value           []byte
	LeaseToken      string
	FenceEpoch      uint64
}

// Clone returns a defensive copy of r with an independent Value slice.
func (r CASRequest) Clone() CASRequest {
	r.Value = CloneBytes(r.Value)
	return r
}

// FenceRequest describes a fencing and lease acquisition request for Key.
type FenceRequest struct {
	Key      string
	Owner    string
	MinEpoch uint64
	TTL      time.Duration
}

// Lease represents an active time-bounded ownership lease with a monotonic
// fencing epoch for Key.
type Lease struct {
	Key       string
	Owner     string
	Epoch     uint64
	Token     string
	ExpiresAt time.Time
}

// CloneBytes returns a defensive copy of b, preserving nil vs non-nil empty slices.
func CloneBytes(b []byte) []byte {
	if b == nil {
		return nil
	}
	cp := make([]byte, len(b))
	copy(cp, b)
	return cp
}

// ValidateKey checks that key is non-empty, valid UTF-8, and free of NUL bytes.
func ValidateKey(key string) error {
	ok, err := faricas.TryValidateKeyBytes([]byte(key))
	if err != nil || !ok {
		return ErrInvalidKey
	}
	return nil
}

// ValidateFenceRequest validates req fields before executing FenceLease.
func ValidateFenceRequest(req FenceRequest) error {
	code, err := faricas.TryValidateFenceRequest([]byte(req.Key), []byte(req.Owner), int64(req.TTL))
	if err != nil {
		return ErrInvalidKey
	}
	switch code {
	case 0:
		return nil
	case 4:
		return ErrInvalidKey
	default:
		return ErrInvalidLease
	}
}
