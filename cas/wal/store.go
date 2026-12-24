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
	"github.com/WillBeebe/pgwire/cas/internal/faricas"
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

	now := s.nowLocked()
	cur, hasEntry := e.entries[req.Key]
	wLease, hasLease := e.leases[req.Key]

	fReq := faricas.CasTransitionReq{
		Key:             []byte(req.Key),
		ExpectedVersion: req.ExpectedVersion,
		ReqFenceEpoch:   req.FenceEpoch,
		ReqLeaseToken:   []byte(req.LeaseToken),
		HasEntry:        hasEntry,
		CurrVersion:     cur.Version,
		EntryEpoch:      cur.Epoch,
		HasLease:        hasLease,
		LeaseEpoch:      wLease.Epoch,
		LeaseToken:      []byte(wLease.Token),
		NowSec:          now.Unix(),
		NowNsec:         int64(now.Nanosecond()),
	}
	if hasLease && !wLease.ExpiresAt.IsZero() {
		fReq.LeaseHasExpiry = true
		exp := wLease.ExpiresAt.UTC()
		fReq.ExpSec = exp.Unix()
		fReq.ExpNsec = int64(exp.Nanosecond())
	}

	out, err := faricas.TryEvalCasTransition(fReq)
	if err != nil {
		return cas.Entry{}, cas.ErrInvalidKey
	}
	if !out.Ok {
		return cas.Entry{}, mapCasSentinel(out.ErrCode)
	}
	if e.seq == math.MaxUint64 {
		return cas.Entry{}, cas.ErrCASMismatch
	}

	nextSeq := e.seq + 1
	nextVer := out.NextVersion
	effectiveEpoch := out.NextEpoch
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

	cur, hasEntry := e.entries[req.Key]
	wLease, hasLease := e.leases[req.Key]
	fout, err := faricas.TryEvalFenceLeaseTransition(faricas.FenceTransitionReq{
		Key:        []byte(req.Key),
		Owner:      []byte(req.Owner),
		TtlNs:      int64(req.TTL),
		MinEpoch:   req.MinEpoch,
		HasEntry:   hasEntry,
		EntryEpoch: cur.Epoch,
		HasLease:   hasLease,
		LeaseEpoch: wLease.Epoch,
	})
	if err != nil {
		return cas.Lease{}, cas.ErrInvalidKey
	}
	if !fout.Ok {
		return cas.Lease{}, mapCasSentinel(fout.ErrCode)
	}
	if e.seq == math.MaxUint64 {
		return cas.Lease{}, cas.ErrFenced
	}

	nextSeq := e.seq + 1
	nextEpoch := fout.NextEpoch

	token := generateFenceToken(nextEpoch, nextSeq)
	now := s.nowLocked()
	expiresAt := now.Add(req.TTL)
	afterMax := expiresAt.After(maxUnixNanoTime)
	var rawNano int64
	if !afterMax {
		rawNano = expiresAt.UnixNano()
	}
	expiresAtNano := faricas.WalClampExpiresNano(afterMax, rawNano)
	if afterMax {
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

func (s *CASStore) entryToCASLocked(key string, ent Entry) cas.Entry {
	wLease, hasLease := s.engine.leases[key]
	epoch := faricas.WalEffectiveEpoch(true, ent.Epoch, hasLease, wLease.Epoch)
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

func mapCasSentinel(code int64) error {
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

func mapWALError(err error) error {
	if err == nil {
		return nil
	}
	var walCode int64
	switch {
	case errors.Is(err, ErrNotFound):
		walCode = 1
	case errors.Is(err, ErrCASConflict):
		walCode = 2
	case errors.Is(err, ErrLeaseExpired):
		walCode = 4
	case errors.Is(err, ErrFenced):
		walCode = 3
	case errors.Is(err, ErrInvalidKey):
		walCode = 7
	case errors.Is(err, ErrClosed):
		walCode = 6
	}
	casCode := faricas.WalMapCasError(walCode)
	if casCode == 0 {
		return err
	}
	return fmt.Errorf("%w: %v", mapCasSentinel(casCode), err)
}
