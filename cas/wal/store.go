package wal

import (
	"context"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/WillBeebe/pgwire/cas"
)

const casTimestampOwnerPrefix = "\x00cas-ts:"

var maxUnixNanoTime = time.Unix(0, math.MaxInt64).UTC()

// CASStore adapts a crash-safe WAL Engine to implement cas.Store.
type CASStore struct {
	engine *Engine
}

var _ cas.Store = (*CASStore)(nil)

// OpenCASStore opens or initializes a WAL Engine in dir and wraps it as a cas.Store.
func OpenCASStore(dir string, opts ...Option) (*CASStore, error) {
	eng, err := Open(dir, opts...)
	if err != nil {
		return nil, err
	}
	return NewCASStore(eng), nil
}

// NewCASStore wraps an existing WAL Engine as a cas.Store.
func NewCASStore(engine *Engine) *CASStore {
	return &CASStore{engine: engine}
}

// Engine returns the underlying WAL Engine, or nil if CASStore was constructed with nil.
func (s *CASStore) Engine() *Engine {
	if s == nil {
		return nil
	}
	return s.engine
}

// Close flushes and closes the underlying WAL Engine. Repeated calls are no-ops.
func (s *CASStore) Close() error {
	if s == nil || s.engine == nil {
		return nil
	}
	return s.engine.Close()
}

// Get retrieves the current Entry for key, or returns cas.ErrNotFound if absent.
func (s *CASStore) Get(ctx context.Context, key string) (cas.Entry, error) {
	if err := checkContext(ctx); err != nil {
		return cas.Entry{}, err
	}
	if s == nil || s.engine == nil {
		return cas.Entry{}, cas.ErrClosed
	}

	e := s.engine
	e.mu.RLock()
	defer e.mu.RUnlock()

	if e.closed || e.file == nil {
		return cas.Entry{}, cas.ErrClosed
	}
	if err := cas.ValidateKey(key); err != nil {
		return cas.Entry{}, err
	}

	ent, ok := e.entries[key]
	if !ok {
		return cas.Entry{}, cas.ErrNotFound
	}
	return s.entryToCASLocked(key, ent), nil
}

// BatchGet retrieves entries for all existing keys in keys. Missing keys are omitted.
func (s *CASStore) BatchGet(ctx context.Context, keys []string) (map[string]cas.Entry, error) {
	if err := checkContext(ctx); err != nil {
		return nil, err
	}
	if s == nil || s.engine == nil {
		return nil, cas.ErrClosed
	}

	e := s.engine
	e.mu.RLock()
	defer e.mu.RUnlock()

	if e.closed || e.file == nil {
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
		if ent, ok := e.entries[k]; ok {
			out[k] = s.entryToCASLocked(k, ent)
		}
	}
	return out, nil
}

// CompareAndSwap atomically validates fencing/lease state and ExpectedVersion
// for req.Key, persists an fsynced WAL put frame, and returns the updated Entry.
func (s *CASStore) CompareAndSwap(ctx context.Context, req cas.CASRequest) (cas.Entry, error) {
	if err := checkContext(ctx); err != nil {
		return cas.Entry{}, err
	}
	if s == nil || s.engine == nil {
		return cas.Entry{}, cas.ErrClosed
	}

	e := s.engine
	e.mu.Lock()
	defer e.mu.Unlock()

	if e.closed || e.file == nil {
		return cas.Entry{}, cas.ErrClosed
	}
	if err := cas.ValidateKey(req.Key); err != nil {
		return cas.Entry{}, err
	}

	now := s.nowLocked()
	cur, hasEntry := e.entries[req.Key]
	wLease, hasLease := e.leases[req.Key]

	keyEpoch := s.effectiveEpochLocked(cur, hasEntry, wLease, hasLease)
	var activeLease *cas.Lease
	if hasLease {
		cl := leaseToCAS(wLease)
		activeLease = &cl
	}

	effectiveEpoch, err := validateCASFenceAndLease(req, keyEpoch, activeLease, now)
	if err != nil {
		return cas.Entry{}, err
	}

	var currVersion uint64
	if hasEntry {
		currVersion = cur.Version
	}
	if req.ExpectedVersion != currVersion || currVersion == math.MaxUint64 {
		return cas.Entry{}, cas.ErrCASMismatch
	}

	nextSeq := e.seq + 1
	nextVer := currVersion + 1
	var flags uint8
	var val []byte
	if req.Value == nil {
		flags = flagNilValue
	} else {
		val = cas.CloneBytes(req.Value)
	}
	owner := encodeUpdatedAtOwner(now)

	rec := frameRecord{
		Op:           opCASPut,
		Flags:        flags,
		Seq:          nextSeq,
		Epoch:        effectiveEpoch,
		EntryVersion: nextVer,
		Key:          []byte(req.Key),
		Value:        val,
		Owner:        []byte(owner),
		Token:        []byte(req.LeaseToken),
	}
	if err := e.appendFrameLocked(rec); err != nil {
		return cas.Entry{}, mapWALError(err)
	}

	e.seq = nextSeq
	ent := Entry{
		Key:     req.Key,
		Value:   val,
		Version: nextVer,
		Epoch:   effectiveEpoch,
		Owner:   owner,
		Token:   req.LeaseToken,
		Seq:     nextSeq,
	}
	e.entries[req.Key] = ent

	return cas.Entry{
		Key:       req.Key,
		Value:     cas.CloneBytes(val),
		Version:   nextVer,
		Epoch:     effectiveEpoch,
		UpdatedAt: now,
	}, nil
}

// FenceLease atomically advances the monotonic fencing epoch for req.Key,
// persists an fsynced WAL fence frame, and returns the new Lease.
func (s *CASStore) FenceLease(ctx context.Context, req cas.FenceRequest) (cas.Lease, error) {
	if err := checkContext(ctx); err != nil {
		return cas.Lease{}, err
	}
	if s == nil || s.engine == nil {
		return cas.Lease{}, cas.ErrClosed
	}

	e := s.engine
	e.mu.Lock()
	defer e.mu.Unlock()

	if e.closed || e.file == nil {
		return cas.Lease{}, cas.ErrClosed
	}
	if err := cas.ValidateFenceRequest(req); err != nil {
		return cas.Lease{}, err
	}

	cur, hasEntry := e.entries[req.Key]
	wLease, hasLease := e.leases[req.Key]
	curEpoch := s.effectiveEpochLocked(cur, hasEntry, wLease, hasLease)
	if curEpoch == math.MaxUint64 {
		return cas.Lease{}, cas.ErrFenced
	}

	nextSeq := e.seq + 1
	nextEpoch := curEpoch + 1
	if req.MinEpoch > nextEpoch {
		nextEpoch = req.MinEpoch
	}

	token := generateFenceToken(nextEpoch, nextSeq)
	now := s.nowLocked()
	expiresAt := now.Add(req.TTL)
	expiresAtNano := clampExpiresAtNano(expiresAt)
	if expiresAtNano == math.MaxInt64 && expiresAt.After(maxUnixNanoTime) {
		expiresAt = maxUnixNanoTime
	}

	rec := frameRecord{
		Op:        opFence,
		Flags:     flagNilValue,
		Seq:       nextSeq,
		Epoch:     nextEpoch,
		ExpiresAt: expiresAtNano,
		Key:       []byte(req.Key),
		Owner:     []byte(req.Owner),
		Token:     []byte(token),
	}
	if err := e.appendFrameLocked(rec); err != nil {
		return cas.Lease{}, mapWALError(err)
	}

	e.seq = nextSeq
	lease := Lease{
		Key:       req.Key,
		Epoch:     nextEpoch,
		Owner:     req.Owner,
		Token:     token,
		Seq:       nextSeq,
		ExpiresAt: expiresAt,
	}
	e.leases[req.Key] = lease
	if hasEntry {
		cur.Epoch = nextEpoch
		e.entries[req.Key] = cur
	}

	return leaseToCAS(lease), nil
}

func (s *CASStore) nowLocked() time.Time {
	if s.engine != nil && s.engine.now != nil {
		return s.engine.now().UTC()
	}
	return time.Now().UTC()
}

func (s *CASStore) effectiveEpochLocked(ent Entry, hasEntry bool, lease Lease, hasLease bool) uint64 {
	var epoch uint64
	if hasEntry {
		epoch = ent.Epoch
	}
	if hasLease && lease.Epoch > epoch {
		epoch = lease.Epoch
	}
	return epoch
}

func (s *CASStore) entryToCASLocked(key string, ent Entry) cas.Entry {
	wLease, hasLease := s.engine.leases[key]
	epoch := s.effectiveEpochLocked(ent, true, wLease, hasLease)
	return cas.Entry{
		Key:       ent.Key,
		Value:     cas.CloneBytes(ent.Value),
		Version:   ent.Version,
		Epoch:     epoch,
		UpdatedAt: decodeUpdatedAtOwner(ent.Owner, ent.Seq),
	}
}

func leaseToCAS(l Lease) cas.Lease {
	return cas.Lease{
		Key:       l.Key,
		Owner:     l.Owner,
		Epoch:     l.Epoch,
		Token:     l.Token,
		ExpiresAt: l.ExpiresAt,
	}
}

func validateCASFenceAndLease(req cas.CASRequest, keyEpoch uint64, lease *cas.Lease, now time.Time) (uint64, error) {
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
		if !lease.ExpiresAt.IsZero() && !now.Before(lease.ExpiresAt) {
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

func encodeUpdatedAtOwner(t time.Time) string {
	return casTimestampOwnerPrefix + strconv.FormatInt(t.UTC().UnixNano(), 10)
}

func decodeUpdatedAtOwner(owner string, seq uint64) time.Time {
	if strings.HasPrefix(owner, casTimestampOwnerPrefix) {
		raw := strings.TrimPrefix(owner, casTimestampOwnerPrefix)
		if ns, err := strconv.ParseInt(raw, 10, 64); err == nil {
			return time.Unix(0, ns).UTC()
		}
	}
	return time.Unix(0, int64(seq)).UTC()
}

func clampExpiresAtNano(t time.Time) int64 {
	if t.After(maxUnixNanoTime) {
		return math.MaxInt64
	}
	ns := t.UnixNano()
	if ns <= 0 {
		return 1
	}
	return ns
}

func mapWALError(err error) error {
	if err == nil {
		return nil
	}
	switch {
	case errors.Is(err, ErrNotFound):
		return fmt.Errorf("%w: %v", cas.ErrNotFound, err)
	case errors.Is(err, ErrCASConflict):
		return fmt.Errorf("%w: %v", cas.ErrCASMismatch, err)
	case errors.Is(err, ErrLeaseExpired):
		return fmt.Errorf("%w: %v", cas.ErrInvalidLease, err)
	case errors.Is(err, ErrFenced):
		return fmt.Errorf("%w: %v", cas.ErrFenced, err)
	case errors.Is(err, ErrInvalidKey):
		return fmt.Errorf("%w: %v", cas.ErrInvalidKey, err)
	case errors.Is(err, ErrClosed):
		return fmt.Errorf("%w: %v", cas.ErrClosed, err)
	default:
		return err
	}
}
