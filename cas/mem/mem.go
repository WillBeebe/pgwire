package mem

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"sync"
	"time"

	"github.com/WillBeebe/pgwire/cas"
	"github.com/WillBeebe/pgwire/cas/internal/faricas"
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

	now := s.now().UTC()
	rec := s.records[req.Key]

	fReq := faricas.CasTransitionReq{
		Key:             []byte(req.Key),
		ExpectedVersion: req.ExpectedVersion,
		ReqFenceEpoch:   req.FenceEpoch,
		ReqLeaseToken:   []byte(req.LeaseToken),
		NowSec:          now.Unix(),
		NowNsec:         int64(now.Nanosecond()),
	}
	if rec != nil {
		fReq.HasEntry = rec.present
		fReq.EntryEpoch = rec.epoch
		if rec.present {
			fReq.CurrVersion = rec.entry.Version
		}
		if rec.lease != nil {
			fReq.HasLease = true
			fReq.LeaseEpoch = rec.lease.Epoch
			fReq.LeaseToken = []byte(rec.lease.Token)
			fReq.LeaseHasExpiry = true
			exp := rec.lease.ExpiresAt.UTC()
			fReq.ExpSec = exp.Unix()
			fReq.ExpNsec = int64(exp.Nanosecond())
		}
	}

	out, err := faricas.TryEvalCasTransition(fReq)
	if err != nil {
		return cas.Entry{}, cas.ErrInvalidKey
	}
	if !out.Ok {
		return cas.Entry{}, mapCasErrCode(out.ErrCode)
	}

	if rec == nil {
		rec = &record{}
		s.records[req.Key] = rec
	}

	rec.present = true
	rec.epoch = out.NextEpoch
	rec.entry = cas.Entry{
		Key:       req.Key,
		Value:     cas.CloneBytes(req.Value),
		Version:   out.NextVersion,
		Epoch:     out.NextEpoch,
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

	rec := s.records[req.Key]
	fReq := faricas.FenceTransitionReq{
		Key:      []byte(req.Key),
		Owner:    []byte(req.Owner),
		TtlNs:    int64(req.TTL),
		MinEpoch: req.MinEpoch,
	}
	if rec != nil {
		fReq.HasEntry = rec.present || rec.epoch > 0
		fReq.EntryEpoch = rec.epoch
		if rec.lease != nil {
			fReq.HasLease = true
			fReq.LeaseEpoch = rec.lease.Epoch
		}
	}

	out, err := faricas.TryEvalFenceLeaseTransition(fReq)
	if err != nil {
		return cas.Lease{}, cas.ErrInvalidKey
	}
	if !out.Ok {
		return cas.Lease{}, mapCasErrCode(out.ErrCode)
	}

	token, err := generateToken()
	if err != nil {
		return cas.Lease{}, err
	}

	now := s.now().UTC()
	lease := cas.Lease{
		Key:       req.Key,
		Owner:     req.Owner,
		Epoch:     out.NextEpoch,
		Token:     token,
		ExpiresAt: now.Add(req.TTL),
	}

	if rec == nil {
		rec = &record{}
		s.records[req.Key] = rec
	}
	rec.epoch = out.NextEpoch
	leaseCopy := lease
	rec.lease = &leaseCopy
	if rec.present {
		rec.entry.Epoch = out.NextEpoch
	}

	return lease, nil
}

func mapCasErrCode(code int64) error {
	switch code {
	case 1:
		return cas.ErrNotFound
	case 2:
		return cas.ErrCASMismatch
	case 3:
		return cas.ErrFenced
	case 4:
		return cas.ErrInvalidKey
	case 5:
		return cas.ErrInvalidLease
	case 6:
		return cas.ErrClosed
	default:
		return cas.ErrCASMismatch
	}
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
