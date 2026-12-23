package wal

import (
	"context"
	"errors"
	"time"
)

// Sentinel errors returned by WAL operations.
var (
	ErrNotFound       = errors.New("wal: key not found")
	ErrCASConflict    = errors.New("wal: compare-and-swap version conflict")
	ErrFenced         = errors.New("wal: stale or invalid lease fence")
	ErrLeaseExpired   = errors.New("wal: lease expired")
	ErrCorruptLog     = errors.New("wal: corrupt WAL record")
	ErrClosed         = errors.New("wal: engine closed")
	ErrInvalidKey     = errors.New("wal: invalid empty key")
	ErrInvalidRequest = errors.New("wal: invalid request")
)

// Store defines the 4-operation atomic compare-and-swap and lease-fencing
// storage interface implemented by Engine.
type Store interface {
	Get(ctx context.Context, key string) (Entry, error)
	BatchGet(ctx context.Context, keys []string) (map[string]Entry, error)
	CompareAndSwap(ctx context.Context, req CASRequest) (Entry, error)
	FenceLease(ctx context.Context, req FenceRequest) (Lease, error)
}

// Entry represents a stored key-value record along with its CAS version and
// fencing metadata.
type Entry struct {
	Key     string
	Value   []byte
	Version uint64
	Epoch   uint64
	Owner   string
	Token   string
	Seq     uint64
}

// CASRequest describes an atomic compare-and-swap mutation on a single key.
// ExpectedVersion == 0 requires the key to be absent (insert-if-not-exists);
// ExpectedVersion > 0 requires the current entry version to match exactly.
type CASRequest struct {
	Key             string
	ExpectedVersion uint64
	Value           []byte
	Delete          bool
	Epoch           uint64
	Owner           string
	Token           string
}

// FenceRequest requests advancing the fencing lease epoch for a key.
// By default (CheckEpoch == false), FenceLease unconditionally advances the
// epoch to max(current+1, MinEpoch). When CheckEpoch is true, ExpectedEpoch
// must match the current epoch or ErrFenced/ErrCASConflict is returned.
type FenceRequest struct {
	Key           string
	Owner         string
	Token         string
	ExpectedEpoch uint64
	CheckEpoch    bool
	MinEpoch      uint64
	TTL           time.Duration
}

// Lease represents the active fencing lease state for a key.
type Lease struct {
	Key       string
	Epoch     uint64
	Owner     string
	Token     string
	Seq       uint64
	ExpiresAt time.Time
}

// Stats summarizes live state and log metrics for an Engine.
type Stats struct {
	Seq      uint64
	Entries  int
	Leases   int
	WALBytes int64
	WALPath  string
}

// Option configures an Engine opened via Open.
type Option func(*engineConfig)

type engineConfig struct {
	maxRecordSize int
	now           func() time.Time
}

func defaultEngineConfig() engineConfig {
	return engineConfig{
		maxRecordSize: defaultMaxRecordSize,
		now:           time.Now,
	}
}

// WithMaxRecordSize sets the maximum allowed payload size in bytes for a single
// WAL record. Non-positive values are ignored.
func WithMaxRecordSize(n int) Option {
	return func(cfg *engineConfig) {
		if n > 0 {
			cfg.maxRecordSize = n
		}
	}
}

// WithClock overrides the wall clock used for lease TTL evaluation.
func WithClock(now func() time.Time) Option {
	return func(cfg *engineConfig) {
		if now != nil {
			cfg.now = now
		}
	}
}
