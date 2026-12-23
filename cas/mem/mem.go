package mem

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"math"
	"sync"
	"time"

	"github.com/WillBeebe/pgwire/cas"
)

var _ cas.Store = (*MemStore)(nil)

// Option configures a MemStore instance.
type Option func(*MemStore)

// WithClock overrides the clock function used for UpdatedAt and lease expiration.
// If fn is nil, time.Now is used.
func WithClock(fn func() time.Time) Option {
	return func(s *MemStore) {
		if fn != nil {
			s.now = fn
		}
	}
}

type record struct {
	present bool
	entry   cas.Entry
	epoch   uint64
	lease   *cas.Lease
}

// MemStore is a thread-safe in-memory implementation of cas.Store protected
// by a sync.RWMutex.
type MemStore struct {
	mu      sync.RWMutex
	closed  bool
	records map[string]*record
	now     func() time.Time
}

// New constructs an initialized in-memory cas.Store.
func New(opts ...Option) *MemStore {
	s := &MemStore{
		records: make(map[string]*record),
		now:     func() time.Time { return time.Now().UTC() },
	}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	return s
}

// Close marks the store as closed. Subsequent Store calls fail with cas.ErrClosed.
// Close is idempotent.
func (s *MemStore) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	return nil
}

// Get retrieves the current Entry for key, or returns cas.ErrNotFound.
func (s *MemStore) Get(ctx context.Context, key string) (cas.Entry, error) {
	if err := checkCtx(ctx); err != nil {
		return cas.Entry{}, err
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	if s.closed {
		return cas.Entry{}, cas.ErrClosed
	}
	if err := cas.ValidateKey(key); err != nil {
		return cas.Entry{}, err
	}

	rec := s.records[key]
	if rec == nil || !rec.present {
		return cas.Entry{}, cas.ErrNotFound
	}
	return rec.entry.Clone(), nil
}

// BatchGet retrieves entries for all existing keys in keys. Missing keys are omitted.
func (s *MemStore) BatchGet(ctx context.Context, keys []string) (map[string]cas.Entry, error) {
	if err := checkCtx(ctx); err != nil {
		return nil, err
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	if s.closed {
		return nil, cas.ErrClosed
	}
	for _, k := range keys {
		if err := cas.ValidateKey(k); err != nil {
			return nil, err
		}
	}

	out := make(map[string]cas.Entry, len(keys))
	for _, k := range keys {
		if _, seen := out[k]; seen {
			continue
		}
		if rec := s.records[k]; rec != nil && rec.present {
			out[k] = rec.entry.Clone()
		}
	}
	return out, nil
}

// CompareAndSwap atomically verifies fencing/lease state and ExpectedVersion
// before updating or inserting the entry for req.Key.
func (s *MemStore) CompareAndSwap(ctx context.Context, req cas.CASRequest) (cas.Entry, error) {
	if err := checkCtx(ctx); err != nil {
		return cas.Entry{}, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed {
		return cas.Entry{}, cas.ErrClosed
	}
	if err := cas.ValidateKey(req.Key); err != nil {
		return cas.Entry{}, err
	}

	now := s.now().UTC()
	rec := s.records[req.Key]

	var keyEpoch uint64
	var lease *cas.Lease
	var currVersion uint64
	if rec != nil {
		keyEpoch = rec.epoch
		lease = rec.lease
		if rec.present {
			currVersion = rec.entry.Version
		}
	}

	effectiveEpoch, err := validateFenceAndLease(req, keyEpoch, lease, now)
	if err != nil {
		return cas.Entry{}, err
	}

	if currVersion != req.ExpectedVersion {
		return cas.Entry{}, cas.ErrCASMismatch
	}
	if currVersion == math.MaxUint64 {
		return cas.Entry{}, cas.ErrCASMismatch
	}

	if rec == nil {
		rec = &record{}
		s.records[req.Key] = rec
	}

	rec.present = true
	rec.epoch = effectiveEpoch
	rec.entry = cas.Entry{
		Key:       req.Key,
		Value:     cas.CloneBytes(req.Value),
		Version:   currVersion + 1,
		Epoch:     effectiveEpoch,
		UpdatedAt: now,
	}
	return rec.entry.Clone(), nil
}

// FenceLease atomically advances the monotonic fencing epoch for req.Key and
// issues a new time-bounded Lease.
func (s *MemStore) FenceLease(ctx context.Context, req cas.FenceRequest) (cas.Lease, error) {
	if err := checkCtx(ctx); err != nil {
		return cas.Lease{}, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed {
		return cas.Lease{}, cas.ErrClosed
	}
	if err := cas.ValidateFenceRequest(req); err != nil {
		return cas.Lease{}, err
	}

	rec := s.records[req.Key]
	var currEpoch uint64
	if rec != nil {
		currEpoch = rec.epoch
	}
	if currEpoch == math.MaxUint64 {
		return cas.Lease{}, cas.ErrFenced
	}

	nextEpoch := currEpoch + 1
	if req.MinEpoch > nextEpoch {
		nextEpoch = req.MinEpoch
	}

	token, err := generateToken()
	if err != nil {
		return cas.Lease{}, err
	}

	now := s.now().UTC()
	lease := cas.Lease{
		Key:       req.Key,
		Owner:     req.Owner,
		Epoch:     nextEpoch,
		Token:     token,
		ExpiresAt: now.Add(req.TTL),
	}

	if rec == nil {
		rec = &record{}
		s.records[req.Key] = rec
	}
	rec.epoch = nextEpoch
	leaseCopy := lease
	rec.lease = &leaseCopy
	if rec.present {
		rec.entry.Epoch = nextEpoch
	}

	return lease, nil
}

func validateFenceAndLease(req cas.CASRequest, keyEpoch uint64, lease *cas.Lease, now time.Time) (uint64, error) {
	if req.FenceEpoch > 0 && req.FenceEpoch < keyEpoch {
		return 0, cas.ErrFenced
	}
	if req.FenceEpoch == 0 && req.LeaseToken == "" && keyEpoch > 0 {
		return 0, cas.ErrFenced
	}

	if lease != nil {
		if req.LeaseToken == "" || req.LeaseToken != lease.Token {
			return 0, cas.ErrInvalidLease
		}
		if !now.Before(lease.ExpiresAt) {
			return 0, cas.ErrInvalidLease
		}
		if req.FenceEpoch > 0 && req.FenceEpoch != lease.Epoch {
			return 0, cas.ErrInvalidLease
		}
		return lease.Epoch, nil
	}

	if req.LeaseToken != "" {
		return 0, cas.ErrInvalidLease
	}
	if req.FenceEpoch > 0 {
		return req.FenceEpoch, nil
	}
	return keyEpoch, nil
}

func checkCtx(ctx context.Context) error {
	if ctx == nil {
		return nil
	}
	return ctx.Err()
}

func generateToken() (string, error) {
	var buf [16]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf[:]), nil
}
