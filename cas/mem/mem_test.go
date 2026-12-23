package mem_test

import (
	"context"
	"errors"
	"fmt"
	"math"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/WillBeebe/pgwire/cas"
	"github.com/WillBeebe/pgwire/cas/mem"
)

func TestRunStoreConformance(t *testing.T) {
	cas.RunStoreConformance(t, func(t *testing.T) cas.Store {
		s := mem.New()
		t.Cleanup(func() {
			_ = s.Close()
		})
		return s
	})
}

func TestMemStoreFakeClockExpiryBoundary(t *testing.T) {
	var cur atomic.Int64
	base := time.Date(2026, 12, 23, 0, 0, 0, 0, time.UTC)
	cur.Store(base.UnixNano())

	s := mem.New(mem.WithClock(func() time.Time {
		return time.Unix(0, cur.Load()).UTC()
	}))
	defer func() { _ = s.Close() }()

	ctx := context.Background()
	lease, err := s.FenceLease(ctx, cas.FenceRequest{
		Key:   "boundary",
		Owner: "w1",
		TTL:   100 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("FenceLease err = %v", err)
	}

	// 1ns before ExpiresAt: still valid.
	cur.Store(lease.ExpiresAt.Add(-time.Nanosecond).UnixNano())
	e1, err := s.CompareAndSwap(ctx, cas.CASRequest{
		Key:             "boundary",
		ExpectedVersion: 0,
		Value:           []byte("before-expiry"),
		LeaseToken:      lease.Token,
		FenceEpoch:      lease.Epoch,
	})
	if err != nil {
		t.Fatalf("CAS 1ns before expiry err = %v", err)
	}
	if e1.Version != 1 || e1.Epoch != lease.Epoch {
		t.Fatalf("unexpected entry before expiry: %+v", e1)
	}

	// Exactly at ExpiresAt: expired (ErrInvalidLease).
	cur.Store(lease.ExpiresAt.UnixNano())
	if _, err := s.CompareAndSwap(ctx, cas.CASRequest{
		Key:             "boundary",
		ExpectedVersion: 1,
		Value:           []byte("at-expiry"),
		LeaseToken:      lease.Token,
		FenceEpoch:      lease.Epoch,
	}); !errors.Is(err, cas.ErrInvalidLease) {
		t.Fatalf("CAS at exact ExpiresAt err = %v, want ErrInvalidLease", err)
	}

	// Past ExpiresAt: still expired even without FenceEpoch.
	cur.Store(lease.ExpiresAt.Add(time.Second).UnixNano())
	if _, err := s.CompareAndSwap(ctx, cas.CASRequest{
		Key:             "boundary",
		ExpectedVersion: 1,
		Value:           []byte("after-expiry"),
		LeaseToken:      lease.Token,
	}); !errors.Is(err, cas.ErrInvalidLease) {
		t.Fatalf("CAS after ExpiresAt err = %v, want ErrInvalidLease", err)
	}

	// Re-fencing issues higher epoch and new valid token.
	lease2, err := s.FenceLease(ctx, cas.FenceRequest{
		Key:   "boundary",
		Owner: "w2",
		TTL:   100 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("re-FenceLease err = %v", err)
	}
	if lease2.Epoch != lease.Epoch+1 {
		t.Fatalf("lease2.Epoch = %d, want %d", lease2.Epoch, lease.Epoch+1)
	}
	e2, err := s.CompareAndSwap(ctx, cas.CASRequest{
		Key:             "boundary",
		ExpectedVersion: 1,
		Value:           []byte("refreshed"),
		LeaseToken:      lease2.Token,
		FenceEpoch:      lease2.Epoch,
	})
	if err != nil || e2.Version != 2 || e2.Epoch != lease2.Epoch {
		t.Fatalf("CAS after re-fence = (%+v, %v), want v2 epoch=%d", e2, err, lease2.Epoch)
	}
}

func TestMemStoreCloseIdempotentAndConcurrent(t *testing.T) {
	s := mem.New()
	ctx := context.Background()

	if _, err := s.CompareAndSwap(ctx, cas.CASRequest{Key: "k", Value: []byte("v")}); err != nil {
		t.Fatalf("seed CAS err = %v", err)
	}

	var wg sync.WaitGroup
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range 100 {
				switch i % 4 {
				case 0:
					_, _ = s.Get(ctx, "k")
				case 1:
					_, _ = s.BatchGet(ctx, []string{"k"})
				case 2:
					_, _ = s.CompareAndSwap(ctx, cas.CASRequest{Key: "k", ExpectedVersion: uint64(i), Value: []byte("x")})
				case 3:
					_, _ = s.FenceLease(ctx, cas.FenceRequest{Key: "k2", Owner: "o", TTL: time.Second})
				}
			}
		}()
	}

	if err := s.Close(); err != nil {
		t.Fatalf("first Close err = %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("second Close err = %v", err)
	}
	wg.Wait()

	if _, err := s.Get(ctx, "k"); !errors.Is(err, cas.ErrClosed) {
		t.Fatalf("Get after Close err = %v, want ErrClosed", err)
	}
}

func TestMemStoreEpochOverflowAndNilCtx(t *testing.T) {
	s := mem.New()
	defer func() { _ = s.Close() }()

	// Nil context is tolerated gracefully without panic.
	var nilCtx context.Context
	if _, err := s.CompareAndSwap(nilCtx, cas.CASRequest{Key: "nilctx", Value: []byte("ok")}); err != nil {
		t.Fatalf("CompareAndSwap(nilCtx) err = %v", err)
	}
	if _, err := s.Get(nilCtx, "nilctx"); err != nil {
		t.Fatalf("Get(nilCtx) err = %v", err)
	}

	// MinEpoch at MaxUint64 succeeds once, then next FenceLease refuses wrap-around.
	lease, err := s.FenceLease(context.Background(), cas.FenceRequest{
		Key:      "max",
		Owner:    "o1",
		MinEpoch: math.MaxUint64,
		TTL:      time.Second,
	})
	if err != nil || lease.Epoch != math.MaxUint64 {
		t.Fatalf("FenceLease(MaxUint64) = (%+v, %v)", lease, err)
	}
	if _, err := s.FenceLease(context.Background(), cas.FenceRequest{
		Key:   "max",
		Owner: "o2",
		TTL:   time.Second,
	}); !errors.Is(err, cas.ErrFenced) {
		t.Fatalf("FenceLease overflow err = %v, want ErrFenced", err)
	}
}

func TestMemStoreConcurrentStress(t *testing.T) {
	s := mem.New()
	defer func() { _ = s.Close() }()
	ctx := context.Background()

	const numKeys = 4
	keys := make([]string, numKeys)
	for i := range numKeys {
		keys[i] = fmt.Sprintf("stress-%d", i)
		if _, err := s.CompareAndSwap(ctx, cas.CASRequest{
			Key:   keys[i],
			Value: []byte("init"),
		}); err != nil {
			t.Fatalf("seed %s err = %v", keys[i], err)
		}
	}

	type commitObs struct {
		key     string
		version uint64
		epoch   uint64
	}
	var obsMu sync.Mutex
	var observations []commitObs
	epochSets := make(map[string]map[uint64]bool)
	for _, k := range keys {
		epochSets[k] = make(map[uint64]bool)
	}

	var wg sync.WaitGroup

	// 1. Concurrent FenceLease + fenced CAS writers.
	const fencedWriters = 12
	const roundsPerWriter = 40
	wg.Add(fencedWriters)
	for w := range fencedWriters {
		go func(id int) {
			defer wg.Done()
			owner := fmt.Sprintf("writer-%d", id)
			for r := range roundsPerWriter {
				key := keys[(id+r)%numKeys]
				lease, err := s.FenceLease(ctx, cas.FenceRequest{
					Key:   key,
					Owner: owner,
					TTL:   30 * time.Second,
				})
				if err != nil {
					t.Errorf("FenceLease(%s) err = %v", key, err)
					return
				}

				obsMu.Lock()
				if epochSets[key][lease.Epoch] {
					t.Errorf("duplicate epoch %d for key %s", lease.Epoch, key)
				}
				epochSets[key][lease.Epoch] = true
				obsMu.Unlock()

				cur, err := s.Get(ctx, key)
				if err != nil {
					t.Errorf("Get(%s) err = %v", key, err)
					return
				}
				if len(cur.Value) > 0 {
					cur.Value[0] ^= 0xff // mutate returned slice concurrently
				}

				payload := []byte(fmt.Sprintf("%s-%d", owner, r))
				updated, err := s.CompareAndSwap(ctx, cas.CASRequest{
					Key:             key,
					ExpectedVersion: cur.Version,
					Value:           payload,
					LeaseToken:      lease.Token,
					FenceEpoch:      lease.Epoch,
				})
				payload[0] ^= 0xff // mutate input slice immediately after call

				switch {
				case err == nil:
					if len(updated.Value) > 0 {
						updated.Value[0] ^= 0xff
					}
					obsMu.Lock()
					observations = append(observations, commitObs{
						key:     key,
						version: updated.Version,
						epoch:   updated.Epoch,
					})
					obsMu.Unlock()
				case errors.Is(err, cas.ErrFenced), errors.Is(err, cas.ErrCASMismatch):
				default:
					t.Errorf("unexpected fenced CAS err for %s: %v", key, err)
					return
				}
			}
		}(w)
	}

	// 2. Concurrent stale/unfenced writers ensuring rejections never corrupt state.
	const staleWriters = 6
	wg.Add(staleWriters)
	for w := range staleWriters {
		go func(id int) {
			defer wg.Done()
			for r := range 60 {
				key := keys[(id+r)%numKeys]
				_, err := s.CompareAndSwap(ctx, cas.CASRequest{
					Key:             key,
					ExpectedVersion: uint64(r%5 + 1),
					Value:           []byte("stale"),
				})
				if err != nil && !errors.Is(err, cas.ErrFenced) && !errors.Is(err, cas.ErrCASMismatch) && !errors.Is(err, cas.ErrInvalidLease) {
					t.Errorf("unexpected stale writer err: %v", err)
					return
				}
			}
		}(w)
	}

	// 3. Concurrent Get & BatchGet readers mutating returned slices.
	const readers = 8
	wg.Add(readers)
	for range readers {
		go func() {
			defer wg.Done()
			for range 120 {
				res, err := s.BatchGet(ctx, keys)
				if err != nil {
					t.Errorf("BatchGet err = %v", err)
					return
				}
				if len(res) != numKeys {
					t.Errorf("BatchGet len = %d, want %d", len(res), numKeys)
					return
				}
				for _, entry := range res {
					if entry.Version == 0 {
						t.Errorf("observed zero version entry: %+v", entry)
					}
					if len(entry.Value) > 0 {
						entry.Value[0] ^= 0xff
					}
				}
			}
		}()
	}

	wg.Wait()

	// Verify per-key commit observations preserve strict version uniqueness and
	// monotonic non-decreasing epochs relative to versions.
	byKey := make(map[string]map[uint64]uint64)
	for _, k := range keys {
		byKey[k] = make(map[uint64]uint64)
	}
	for _, o := range observations {
		if prev, dup := byKey[o.key][o.version]; dup {
			t.Fatalf("duplicate version %d observed on %s (epochs %d and %d)", o.version, o.key, prev, o.epoch)
		}
		byKey[o.key][o.version] = o.epoch
	}

	for _, k := range keys {
		final, err := s.Get(ctx, k)
		if err != nil {
			t.Fatalf("final Get(%s) err = %v", k, err)
		}
		if final.Version < 1 || final.Epoch < 1 {
			t.Fatalf("final %s = %+v, expected version>=1 and epoch>=1", k, final)
		}
		var maxEpoch uint64
		for v := uint64(2); v <= final.Version; v++ {
			if ep, ok := byKey[k][v]; ok {
				if ep < maxEpoch {
					t.Fatalf("non-monotonic epoch on %s at version %d: %d < %d", k, v, ep, maxEpoch)
				}
				maxEpoch = ep
			}
		}
	}
}
