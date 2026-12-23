package cas

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// RunStoreConformance runs the complete behavioral, defensive-copy, fencing,
// lease, and concurrency conformance test suite against any Store implementation.
// factory is called once per subtest and must return a fresh, empty Store.
func RunStoreConformance(t *testing.T, factory func(*testing.T) Store) {
	t.Helper()
	if factory == nil {
		t.Fatal("cas.RunStoreConformance: factory must not be nil")
	}

	t.Run("GetNotFoundAndInvalidKey", func(t *testing.T) {
		runTestGetNotFoundAndInvalidKey(t, factory(t))
	})
	t.Run("InsertAndUpdateCAS", func(t *testing.T) {
		runTestInsertAndUpdateCAS(t, factory(t))
	})
	t.Run("BatchGet", func(t *testing.T) {
		runTestBatchGet(t, factory(t))
	})
	t.Run("DefensiveCopy", func(t *testing.T) {
		runTestDefensiveCopy(t, factory(t))
	})
	t.Run("FenceLeaseAndMonotonicEpochs", func(t *testing.T) {
		runTestFenceLeaseAndMonotonicEpochs(t, factory(t))
	})
	t.Run("LeaseExpiration", func(t *testing.T) {
		runTestLeaseExpiration(t, factory(t))
	})
	t.Run("DirectFenceEpochWithoutLease", func(t *testing.T) {
		runTestDirectFenceEpochWithoutLease(t, factory(t))
	})
	t.Run("ContextCancellation", func(t *testing.T) {
		runTestContextCancellation(t, factory(t))
	})
	t.Run("ConcurrentCASRace", func(t *testing.T) {
		runTestConcurrentCASRace(t, factory(t))
	})
	t.Run("ConcurrentFenceLeaseRace", func(t *testing.T) {
		runTestConcurrentFenceLeaseRace(t, factory(t))
	})
	t.Run("ClosedStore", func(t *testing.T) {
		runTestClosedStore(t, factory(t))
	})
}

func runTestGetNotFoundAndInvalidKey(t *testing.T, s Store) {
	t.Helper()
	ctx := context.Background()

	_, err := s.Get(ctx, "missing")
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("Get(missing) err = %v, want ErrNotFound", err)
	}

	for _, bad := range []string{"", "bad\x00key", string([]byte{0xff, 0xfe})} {
		if _, err := s.Get(ctx, bad); !errors.Is(err, ErrInvalidKey) {
			t.Fatalf("Get(%q) err = %v, want ErrInvalidKey", bad, err)
		}
		if _, err := s.CompareAndSwap(ctx, CASRequest{Key: bad, Value: []byte("v")}); !errors.Is(err, ErrInvalidKey) {
			t.Fatalf("CompareAndSwap(%q) err = %v, want ErrInvalidKey", bad, err)
		}
		if _, err := s.FenceLease(ctx, FenceRequest{Key: bad, Owner: "o", TTL: time.Second}); !errors.Is(err, ErrInvalidKey) {
			t.Fatalf("FenceLease(%q) err = %v, want ErrInvalidKey", bad, err)
		}
	}
}

func runTestInsertAndUpdateCAS(t *testing.T, s Store) {
	t.Helper()
	ctx := context.Background()

	// Updating absent key with ExpectedVersion > 0 must fail with ErrCASMismatch.
	if _, err := s.CompareAndSwap(ctx, CASRequest{
		Key:             "k1",
		ExpectedVersion: 1,
		Value:           []byte("v1"),
	}); !errors.Is(err, ErrCASMismatch) {
		t.Fatalf("CompareAndSwap(absent, ExpectedVersion=1) err = %v, want ErrCASMismatch", err)
	}
	if _, err := s.Get(ctx, "k1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Get(k1) after failed CAS err = %v, want ErrNotFound", err)
	}

	// ExpectedVersion == 0 inserts if absent.
	e1, err := s.CompareAndSwap(ctx, CASRequest{
		Key:             "k1",
		ExpectedVersion: 0,
		Value:           []byte("v1"),
	})
	if err != nil {
		t.Fatalf("insert CompareAndSwap err = %v", err)
	}
	if e1.Key != "k1" || !bytes.Equal(e1.Value, []byte("v1")) || e1.Version != 1 || e1.Epoch != 0 || e1.UpdatedAt.IsZero() {
		t.Fatalf("unexpected inserted entry: %+v", e1)
	}

	got, err := s.Get(ctx, "k1")
	if err != nil {
		t.Fatalf("Get(k1) err = %v", err)
	}
	if got.Version != 1 || !bytes.Equal(got.Value, []byte("v1")) || got.Epoch != 0 {
		t.Fatalf("Get(k1) = %+v, want version=1 epoch=0 value=v1", got)
	}

	// Duplicate insert-if-absent must fail with ErrCASMismatch without mutating.
	if _, err := s.CompareAndSwap(ctx, CASRequest{
		Key:             "k1",
		ExpectedVersion: 0,
		Value:           []byte("overwrite"),
	}); !errors.Is(err, ErrCASMismatch) {
		t.Fatalf("duplicate insert err = %v, want ErrCASMismatch", err)
	}

	// Wrong higher ExpectedVersion must fail with ErrCASMismatch.
	if _, err := s.CompareAndSwap(ctx, CASRequest{
		Key:             "k1",
		ExpectedVersion: 99,
		Value:           []byte("overwrite"),
	}); !errors.Is(err, ErrCASMismatch) {
		t.Fatalf("wrong version CAS err = %v, want ErrCASMismatch", err)
	}

	// Valid update increments Version monotonically.
	e2, err := s.CompareAndSwap(ctx, CASRequest{
		Key:             "k1",
		ExpectedVersion: 1,
		Value:           []byte("v2"),
	})
	if err != nil {
		t.Fatalf("update CompareAndSwap err = %v", err)
	}
	if e2.Version != 2 || !bytes.Equal(e2.Value, []byte("v2")) || e2.UpdatedAt.Before(e1.UpdatedAt) {
		t.Fatalf("unexpected updated entry: %+v (prev %+v)", e2, e1)
	}

	// Stale ExpectedVersion == 1 fails.
	if _, err := s.CompareAndSwap(ctx, CASRequest{
		Key:             "k1",
		ExpectedVersion: 1,
		Value:           []byte("stale"),
	}); !errors.Is(err, ErrCASMismatch) {
		t.Fatalf("stale version CAS err = %v, want ErrCASMismatch", err)
	}

	// Empty / nil value storage must still exist and be retrievable.
	eEmpty, err := s.CompareAndSwap(ctx, CASRequest{
		Key:             "empty",
		ExpectedVersion: 0,
		Value:           []byte{},
	})
	if err != nil {
		t.Fatalf("empty value insert err = %v", err)
	}
	if eEmpty.Version != 1 || len(eEmpty.Value) != 0 {
		t.Fatalf("unexpected empty entry: %+v", eEmpty)
	}
	gotEmpty, err := s.Get(ctx, "empty")
	if err != nil || gotEmpty.Version != 1 || len(gotEmpty.Value) != 0 {
		t.Fatalf("Get(empty) = (%+v, %v), want version 1 empty value", gotEmpty, err)
	}
}

func runTestBatchGet(t *testing.T, s Store) {
	t.Helper()
	ctx := context.Background()

	// Empty input returns empty non-nil map without error.
	res, err := s.BatchGet(ctx, nil)
	if err != nil || res == nil || len(res) != 0 {
		t.Fatalf("BatchGet(nil) = (%v, %v), want empty non-nil map", res, err)
	}
	res, err = s.BatchGet(ctx, []string{})
	if err != nil || res == nil || len(res) != 0 {
		t.Fatalf("BatchGet([]) = (%v, %v), want empty non-nil map", res, err)
	}

	// All missing keys returns empty map, not ErrNotFound.
	res, err = s.BatchGet(ctx, []string{"m1", "m2"})
	if err != nil || len(res) != 0 {
		t.Fatalf("BatchGet(all missing) = (%v, %v), want empty map, nil", res, err)
	}

	if _, err := s.CompareAndSwap(ctx, CASRequest{Key: "a", Value: []byte("va")}); err != nil {
		t.Fatalf("insert a: %v", err)
	}
	if _, err := s.CompareAndSwap(ctx, CASRequest{Key: "b", Value: []byte("vb")}); err != nil {
		t.Fatalf("insert b: %v", err)
	}

	// Mixed existing, duplicate, and missing keys.
	res, err = s.BatchGet(ctx, []string{"a", "missing", "b", "a"})
	if err != nil {
		t.Fatalf("BatchGet mixed err = %v", err)
	}
	if len(res) != 2 {
		t.Fatalf("BatchGet len = %d, want 2", len(res))
	}
	if !bytes.Equal(res["a"].Value, []byte("va")) || res["a"].Version != 1 {
		t.Fatalf("res[a] = %+v, want va v1", res["a"])
	}
	if !bytes.Equal(res["b"].Value, []byte("vb")) || res["b"].Version != 1 {
		t.Fatalf("res[b] = %+v, want vb v1", res["b"])
	}

	// Any invalid key in batch fails the whole BatchGet with ErrInvalidKey.
	if _, err := s.BatchGet(ctx, []string{"a", "", "b"}); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("BatchGet with invalid key err = %v, want ErrInvalidKey", err)
	}
}

func runTestDefensiveCopy(t *testing.T, s Store) {
	t.Helper()
	ctx := context.Background()

	in := []byte("original")
	out, err := s.CompareAndSwap(ctx, CASRequest{Key: "dc", Value: in})
	if err != nil {
		t.Fatalf("CompareAndSwap err = %v", err)
	}

	// Mutate caller input slice and returned slice.
	in[0] = 'X'
	out.Value[1] = 'Y'

	got, err := s.Get(ctx, "dc")
	if err != nil {
		t.Fatalf("Get err = %v", err)
	}
	if !bytes.Equal(got.Value, []byte("original")) {
		t.Fatalf("stored value mutated via input/output slice: got %q, want %q", got.Value, "original")
	}

	// Mutate slice returned from Get.
	got.Value[2] = 'Z'
	got2, err := s.Get(ctx, "dc")
	if err != nil {
		t.Fatalf("second Get err = %v", err)
	}
	if !bytes.Equal(got2.Value, []byte("original")) {
		t.Fatalf("stored value mutated via Get slice: got %q, want %q", got2.Value, "original")
	}

	// Mutate slice returned from BatchGet.
	batch, err := s.BatchGet(ctx, []string{"dc"})
	if err != nil {
		t.Fatalf("BatchGet err = %v", err)
	}
	batch["dc"].Value[3] = 'W'

	got3, err := s.Get(ctx, "dc")
	if err != nil {
		t.Fatalf("third Get err = %v", err)
	}
	if !bytes.Equal(got3.Value, []byte("original")) {
		t.Fatalf("stored value mutated via BatchGet slice: got %q, want %q", got3.Value, "original")
	}
}

func runTestFenceLeaseAndMonotonicEpochs(t *testing.T, s Store) {
	t.Helper()
	ctx := context.Background()

	// Invalid FenceRequest inputs.
	if _, err := s.FenceLease(ctx, FenceRequest{Key: "k", Owner: "", TTL: time.Second}); !errors.Is(err, ErrInvalidLease) {
		t.Fatalf("FenceLease(empty owner) err = %v, want ErrInvalidLease", err)
	}
	for _, ttl := range []time.Duration{0, -time.Millisecond} {
		if _, err := s.FenceLease(ctx, FenceRequest{Key: "k", Owner: "o1", TTL: ttl}); !errors.Is(err, ErrInvalidLease) {
			t.Fatalf("FenceLease(ttl=%v) err = %v, want ErrInvalidLease", ttl, err)
		}
	}

	// Supplying a LeaseToken when no lease exists must fail with ErrInvalidLease.
	if _, err := s.CompareAndSwap(ctx, CASRequest{
		Key:        "k",
		Value:      []byte("v"),
		LeaseToken: "no-such-token",
	}); !errors.Is(err, ErrInvalidLease) {
		t.Fatalf("CompareAndSwap with bogus token when unleased err = %v, want ErrInvalidLease", err)
	}

	// FenceLease on absent key issues epoch 1 without creating KV entry.
	l1, err := s.FenceLease(ctx, FenceRequest{Key: "k", Owner: "owner-a", TTL: 5 * time.Second})
	if err != nil {
		t.Fatalf("FenceLease l1 err = %v", err)
	}
	if l1.Key != "k" || l1.Owner != "owner-a" || l1.Epoch != 1 || l1.Token == "" || l1.ExpiresAt.IsZero() {
		t.Fatalf("unexpected l1: %+v", l1)
	}
	if _, err := s.Get(ctx, "k"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Get(k) after FenceLease without write err = %v, want ErrNotFound", err)
	}
	if batch, err := s.BatchGet(ctx, []string{"k"}); err != nil || len(batch) != 0 {
		t.Fatalf("BatchGet(k) after FenceLease without write = (%v, %v), want empty, nil", batch, err)
	}

	// Unfenced write on fenced key fails with ErrFenced.
	if _, err := s.CompareAndSwap(ctx, CASRequest{Key: "k", Value: []byte("unfenced")}); !errors.Is(err, ErrFenced) {
		t.Fatalf("unfenced CAS on leased key err = %v, want ErrFenced", err)
	}

	// Insert with valid lease token + matching epoch succeeds.
	e1, err := s.CompareAndSwap(ctx, CASRequest{
		Key:             "k",
		ExpectedVersion: 0,
		Value:           []byte("a1"),
		LeaseToken:      l1.Token,
		FenceEpoch:      l1.Epoch,
	})
	if err != nil {
		t.Fatalf("CAS with l1 err = %v", err)
	}
	if e1.Version != 1 || e1.Epoch != l1.Epoch {
		t.Fatalf("unexpected e1: %+v", e1)
	}

	// Update with valid lease token and FenceEpoch == 0 succeeds.
	e2, err := s.CompareAndSwap(ctx, CASRequest{
		Key:             "k",
		ExpectedVersion: 1,
		Value:           []byte("a2"),
		LeaseToken:      l1.Token,
	})
	if err != nil {
		t.Fatalf("CAS with l1 token only err = %v", err)
	}
	if e2.Version != 2 || e2.Epoch != l1.Epoch {
		t.Fatalf("unexpected e2: %+v", e2)
	}

	// New FenceLease fences l1 and updates existing Entry.Epoch without changing Version/Value.
	l2, err := s.FenceLease(ctx, FenceRequest{Key: "k", Owner: "owner-b", TTL: 5 * time.Second})
	if err != nil {
		t.Fatalf("FenceLease l2 err = %v", err)
	}
	if l2.Epoch <= l1.Epoch || l2.Token == "" || l2.Token == l1.Token || l2.Owner != "owner-b" {
		t.Fatalf("unexpected l2: %+v (l1=%+v)", l2, l1)
	}
	got, err := s.Get(ctx, "k")
	if err != nil {
		t.Fatalf("Get(k) after l2 err = %v", err)
	}
	if got.Version != 2 || got.Epoch != l2.Epoch || !bytes.Equal(got.Value, []byte("a2")) {
		t.Fatalf("Get(k) after l2 = %+v, want v2 epoch=%d value=a2", got, l2.Epoch)
	}

	// Stale writer with old epoch (even with stale ExpectedVersion) gets ErrFenced.
	if _, err := s.CompareAndSwap(ctx, CASRequest{
		Key:             "k",
		ExpectedVersion: 1,
		Value:           []byte("stale"),
		LeaseToken:      l1.Token,
		FenceEpoch:      l1.Epoch,
	}); !errors.Is(err, ErrFenced) {
		t.Fatalf("stale writer err = %v, want ErrFenced", err)
	}

	// Wrong token with current epoch fails with ErrInvalidLease.
	if _, err := s.CompareAndSwap(ctx, CASRequest{
		Key:             "k",
		ExpectedVersion: 2,
		Value:           []byte("bad-tok"),
		LeaseToken:      "wrong-token",
		FenceEpoch:      l2.Epoch,
	}); !errors.Is(err, ErrInvalidLease) {
		t.Fatalf("wrong token CAS err = %v, want ErrInvalidLease", err)
	}

	// Higher FenceEpoch than l2.Epoch with l2.Token fails with ErrInvalidLease and does not advance epoch.
	if _, err := s.CompareAndSwap(ctx, CASRequest{
		Key:             "k",
		ExpectedVersion: 2,
		Value:           []byte("bad-epoch"),
		LeaseToken:      l2.Token,
		FenceEpoch:      l2.Epoch + 1,
	}); !errors.Is(err, ErrInvalidLease) {
		t.Fatalf("mismatched high FenceEpoch with lease err = %v, want ErrInvalidLease", err)
	}

	// Missing LeaseToken with matching FenceEpoch on leased key fails with ErrInvalidLease.
	if _, err := s.CompareAndSwap(ctx, CASRequest{
		Key:             "k",
		ExpectedVersion: 2,
		Value:           []byte("no-tok"),
		FenceEpoch:      l2.Epoch,
	}); !errors.Is(err, ErrInvalidLease) {
		t.Fatalf("missing token on leased key err = %v, want ErrInvalidLease", err)
	}

	// Valid l2 write succeeds.
	e3, err := s.CompareAndSwap(ctx, CASRequest{
		Key:             "k",
		ExpectedVersion: 2,
		Value:           []byte("b1"),
		LeaseToken:      l2.Token,
		FenceEpoch:      l2.Epoch,
	})
	if err != nil {
		t.Fatalf("CAS with l2 err = %v", err)
	}
	if e3.Version != 3 || e3.Epoch != l2.Epoch {
		t.Fatalf("unexpected e3: %+v", e3)
	}

	// MinEpoch floor jumps epoch and subsequent FenceLease with equal MinEpoch still advances.
	l3, err := s.FenceLease(ctx, FenceRequest{Key: "k", Owner: "owner-c", MinEpoch: l2.Epoch + 10, TTL: 5 * time.Second})
	if err != nil {
		t.Fatalf("FenceLease l3 err = %v", err)
	}
	if l3.Epoch != l2.Epoch+10 {
		t.Fatalf("l3.Epoch = %d, want %d", l3.Epoch, l2.Epoch+10)
	}
	l4, err := s.FenceLease(ctx, FenceRequest{Key: "k", Owner: "owner-d", MinEpoch: l3.Epoch, TTL: 5 * time.Second})
	if err != nil {
		t.Fatalf("FenceLease l4 err = %v", err)
	}
	if l4.Epoch <= l3.Epoch {
		t.Fatalf("l4.Epoch = %d, want > %d", l4.Epoch, l3.Epoch)
	}
}

func runTestLeaseExpiration(t *testing.T, s Store) {
	t.Helper()
	ctx := context.Background()

	const ttl = 40 * time.Millisecond
	l1, err := s.FenceLease(ctx, FenceRequest{Key: "exp", Owner: "w1", TTL: ttl})
	if err != nil {
		t.Fatalf("FenceLease err = %v", err)
	}

	time.Sleep(ttl + 40*time.Millisecond)

	if _, err := s.CompareAndSwap(ctx, CASRequest{
		Key:             "exp",
		ExpectedVersion: 0,
		Value:           []byte("late"),
		LeaseToken:      l1.Token,
		FenceEpoch:      l1.Epoch,
	}); !errors.Is(err, ErrInvalidLease) {
		t.Fatalf("expired lease CAS err = %v, want ErrInvalidLease", err)
	}

	// Acquiring a fresh lease succeeds with higher epoch.
	l2, err := s.FenceLease(ctx, FenceRequest{Key: "exp", Owner: "w2", TTL: 5 * time.Second})
	if err != nil {
		t.Fatalf("re-FenceLease err = %v", err)
	}
	if l2.Epoch <= l1.Epoch {
		t.Fatalf("re-fenced epoch = %d, want > %d", l2.Epoch, l1.Epoch)
	}
	if _, err := s.CompareAndSwap(ctx, CASRequest{
		Key:             "exp",
		ExpectedVersion: 0,
		Value:           []byte("fresh"),
		LeaseToken:      l2.Token,
		FenceEpoch:      l2.Epoch,
	}); err != nil {
		t.Fatalf("CAS with refreshed lease err = %v", err)
	}
}

func runTestDirectFenceEpochWithoutLease(t *testing.T, s Store) {
	t.Helper()
	ctx := context.Background()

	e1, err := s.CompareAndSwap(ctx, CASRequest{
		Key:             "direct",
		ExpectedVersion: 0,
		Value:           []byte("v1"),
		FenceEpoch:      2,
	})
	if err != nil {
		t.Fatalf("CAS with FenceEpoch=2 err = %v", err)
	}
	if e1.Version != 1 || e1.Epoch != 2 {
		t.Fatalf("unexpected entry: %+v", e1)
	}

	// Lower FenceEpoch fails with ErrFenced.
	if _, err := s.CompareAndSwap(ctx, CASRequest{
		Key:             "direct",
		ExpectedVersion: 1,
		Value:           []byte("stale"),
		FenceEpoch:      1,
	}); !errors.Is(err, ErrFenced) {
		t.Fatalf("stale FenceEpoch=1 err = %v, want ErrFenced", err)
	}

	// Unfenced write fails with ErrFenced.
	if _, err := s.CompareAndSwap(ctx, CASRequest{
		Key:             "direct",
		ExpectedVersion: 1,
		Value:           []byte("unfenced"),
	}); !errors.Is(err, ErrFenced) {
		t.Fatalf("unfenced write err = %v, want ErrFenced", err)
	}

	// Failed CAS with higher FenceEpoch must NOT advance stored epoch.
	if _, err := s.CompareAndSwap(ctx, CASRequest{
		Key:             "direct",
		ExpectedVersion: 99,
		Value:           []byte("mismatch"),
		FenceEpoch:      10,
	}); !errors.Is(err, ErrCASMismatch) {
		t.Fatalf("mismatched CAS err = %v, want ErrCASMismatch", err)
	}
	got, err := s.Get(ctx, "direct")
	if err != nil || got.Epoch != 2 {
		t.Fatalf("Get(direct) after failed CAS = (%+v, %v), want Epoch=2", got, err)
	}

	// Higher FenceEpoch succeeds when version matches.
	e2, err := s.CompareAndSwap(ctx, CASRequest{
		Key:             "direct",
		ExpectedVersion: 1,
		Value:           []byte("v2"),
		FenceEpoch:      3,
	})
	if err != nil || e2.Version != 2 || e2.Epoch != 3 {
		t.Fatalf("CAS with FenceEpoch=3 = (%+v, %v), want v2 epoch=3", e2, err)
	}

	// FenceLease after direct FenceEpoch preserves monotonicity.
	lease, err := s.FenceLease(ctx, FenceRequest{Key: "direct", Owner: "o1", TTL: 5 * time.Second})
	if err != nil {
		t.Fatalf("FenceLease after direct epoch err = %v", err)
	}
	if lease.Epoch <= 3 {
		t.Fatalf("lease.Epoch = %d, want > 3", lease.Epoch)
	}
}

func runTestContextCancellation(t *testing.T, s Store) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	if _, err := s.Get(ctx, "k"); !errors.Is(err, context.Canceled) {
		t.Fatalf("Get(canceled) err = %v, want context.Canceled", err)
	}
	if _, err := s.BatchGet(ctx, []string{"k"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("BatchGet(canceled) err = %v, want context.Canceled", err)
	}
	if _, err := s.CompareAndSwap(ctx, CASRequest{Key: "k", Value: []byte("v")}); !errors.Is(err, context.Canceled) {
		t.Fatalf("CompareAndSwap(canceled) err = %v, want context.Canceled", err)
	}
	if _, err := s.FenceLease(ctx, FenceRequest{Key: "k", Owner: "o", TTL: time.Second}); !errors.Is(err, context.Canceled) {
		t.Fatalf("FenceLease(canceled) err = %v, want context.Canceled", err)
	}
}

func runTestConcurrentCASRace(t *testing.T, s Store) {
	t.Helper()
	ctx := context.Background()

	// Part 1: Exactly one goroutine wins ExpectedVersion == 0 insert-if-absent.
	const contenders = 12
	var winners atomic.Int64
	var wg sync.WaitGroup
	wg.Add(contenders)
	start := make(chan struct{})
	for i := range contenders {
		go func(id int) {
			defer wg.Done()
			<-start
			_, err := s.CompareAndSwap(ctx, CASRequest{
				Key:             "race-init",
				ExpectedVersion: 0,
				Value:           []byte(fmt.Sprintf("winner-%d", id)),
			})
			if err == nil {
				winners.Add(1)
			} else if !errors.Is(err, ErrCASMismatch) {
				t.Errorf("unexpected error during insert race: %v", err)
			}
		}(i)
	}
	close(start)
	wg.Wait()
	if got := winners.Load(); got != 1 {
		t.Fatalf("insert-if-absent winners = %d, want 1", got)
	}

	// Part 2: Concurrent CAS increment loop with concurrent Get / BatchGet readers.
	if _, err := s.CompareAndSwap(ctx, CASRequest{
		Key:             "counter",
		ExpectedVersion: 0,
		Value:           []byte("0"),
	}); err != nil {
		t.Fatalf("init counter: %v", err)
	}

	const workers = 8
	const perWorker = 10
	wg.Add(workers)
	for range workers {
		go func() {
			defer wg.Done()
			for range perWorker {
				for {
					cur, err := s.Get(ctx, "counter")
					if err != nil {
						t.Errorf("Get(counter) err = %v", err)
						return
					}
					n, err := strconv.Atoi(string(cur.Value))
					if err != nil {
						t.Errorf("invalid counter value %q: %v", cur.Value, err)
						return
					}
					// Mutate cur.Value to ensure defensive copying under race detector.
					if len(cur.Value) > 0 {
						cur.Value[0] = 'X'
					}
					next := []byte(strconv.Itoa(n + 1))
					_, err = s.CompareAndSwap(ctx, CASRequest{
						Key:             "counter",
						ExpectedVersion: cur.Version,
						Value:           next,
					})
					if err == nil {
						// Mutate input slice after successful CAS.
						next[0] = 'Y'
						break
					}
					if !errors.Is(err, ErrCASMismatch) {
						t.Errorf("unexpected CAS error: %v", err)
						return
					}
				}
			}
		}()
	}
	wg.Wait()

	final, err := s.Get(ctx, "counter")
	if err != nil {
		t.Fatalf("final Get(counter) err = %v", err)
	}
	wantVal := strconv.Itoa(workers * perWorker)
	if string(final.Value) != wantVal || final.Version != uint64(workers*perWorker+1) {
		t.Fatalf("final counter = (val=%q, ver=%d), want (val=%q, ver=%d)",
			final.Value, final.Version, wantVal, workers*perWorker+1)
	}
}

func runTestConcurrentFenceLeaseRace(t *testing.T, s Store) {
	t.Helper()
	ctx := context.Background()

	const workers = 6
	const rounds = 5

	var mu sync.Mutex
	seenEpochs := make(map[uint64]bool)

	var wg sync.WaitGroup
	wg.Add(workers)
	for id := range workers {
		go func(workerID int) {
			defer wg.Done()
			owner := fmt.Sprintf("worker-%d", workerID)
			for r := range rounds {
				lease, err := s.FenceLease(ctx, FenceRequest{
					Key:   "fenced-race",
					Owner: owner,
					TTL:   30 * time.Second,
				})
				if err != nil {
					t.Errorf("FenceLease err = %v", err)
					return
				}

				mu.Lock()
				if seenEpochs[lease.Epoch] {
					t.Errorf("duplicate epoch issued: %d", lease.Epoch)
				}
				seenEpochs[lease.Epoch] = true
				mu.Unlock()

				var expectedVer uint64
				if cur, err := s.Get(ctx, "fenced-race"); err == nil {
					expectedVer = cur.Version
				} else if !errors.Is(err, ErrNotFound) {
					t.Errorf("Get(fenced-race) err = %v", err)
					return
				}

				_, err = s.CompareAndSwap(ctx, CASRequest{
					Key:             "fenced-race",
					ExpectedVersion: expectedVer,
					Value:           []byte(fmt.Sprintf("%s-%d", owner, r)),
					LeaseToken:      lease.Token,
					FenceEpoch:      lease.Epoch,
				})
				if err != nil && !errors.Is(err, ErrFenced) && !errors.Is(err, ErrCASMismatch) {
					t.Errorf("unexpected CAS error under fencing race: %v", err)
					return
				}
			}
		}(id)
	}
	wg.Wait()

	if len(seenEpochs) != workers*rounds {
		t.Fatalf("issued epochs count = %d, want %d", len(seenEpochs), workers*rounds)
	}
}

func runTestClosedStore(t *testing.T, s Store) {
	t.Helper()
	closer, ok := s.(io.Closer)
	if !ok {
		return
	}
	if err := closer.Close(); err != nil {
		t.Fatalf("Close() err = %v", err)
	}

	ctx := context.Background()
	if _, err := s.Get(ctx, "k"); !errors.Is(err, ErrClosed) {
		t.Fatalf("Get after Close err = %v, want ErrClosed", err)
	}
	if _, err := s.BatchGet(ctx, []string{"k"}); !errors.Is(err, ErrClosed) {
		t.Fatalf("BatchGet after Close err = %v, want ErrClosed", err)
	}
	if _, err := s.CompareAndSwap(ctx, CASRequest{Key: "k", Value: []byte("v")}); !errors.Is(err, ErrClosed) {
		t.Fatalf("CompareAndSwap after Close err = %v, want ErrClosed", err)
	}
	if _, err := s.FenceLease(ctx, FenceRequest{Key: "k", Owner: "o", TTL: time.Second}); !errors.Is(err, ErrClosed) {
		t.Fatalf("FenceLease after Close err = %v, want ErrClosed", err)
	}
}
