package wal_test

import (
	"bytes"
	"context"
	"errors"
	"math"
	"sync/atomic"
	"testing"
	"time"

	"github.com/WillBeebe/pgwire/cas"
	"github.com/WillBeebe/pgwire/cas/wal"
)

func TestCASStoreConformance(t *testing.T) {
	cas.RunStoreConformance(t, func(t *testing.T) cas.Store {
		s, err := wal.OpenCASStore(t.TempDir())
		if err != nil {
			t.Fatalf("OpenCASStore err = %v", err)
		}
		t.Cleanup(func() {
			_ = s.Close()
		})
		return s
	})
}

func TestCASStoreFakeClockExpiryBoundary(t *testing.T) {
	var cur atomic.Int64
	base := time.Date(2026, 12, 23, 0, 0, 0, 0, time.UTC)
	cur.Store(base.UnixNano())

	s, err := wal.OpenCASStore(t.TempDir(), wal.WithClock(func() time.Time {
		return time.Unix(0, cur.Load()).UTC()
	}))
	if err != nil {
		t.Fatalf("OpenCASStore err = %v", err)
	}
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

func TestCASStorePersistenceAndCompactionAcrossReopen(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()

	s, err := wal.OpenCASStore(dir)
	if err != nil {
		t.Fatalf("OpenCASStore err = %v", err)
	}

	e1, err := s.CompareAndSwap(ctx, cas.CASRequest{
		Key:             "plain",
		ExpectedVersion: 0,
		Value:           []byte("v1"),
	})
	if err != nil {
		t.Fatalf("insert plain err = %v", err)
	}
	e2, err := s.CompareAndSwap(ctx, cas.CASRequest{
		Key:             "plain",
		ExpectedVersion: 1,
		Value:           []byte("v2"),
	})
	if err != nil {
		t.Fatalf("update plain err = %v", err)
	}
	if _, err := s.CompareAndSwap(ctx, cas.CASRequest{
		Key:             "empty",
		ExpectedVersion: 0,
		Value:           []byte{},
	}); err != nil {
		t.Fatalf("insert empty err = %v", err)
	}

	l1, err := s.FenceLease(ctx, cas.FenceRequest{
		Key:   "leased",
		Owner: "owner-1",
		TTL:   30 * time.Second,
	})
	if err != nil {
		t.Fatalf("FenceLease l1 err = %v", err)
	}
	eLeased, err := s.CompareAndSwap(ctx, cas.CASRequest{
		Key:             "leased",
		ExpectedVersion: 0,
		Value:           []byte("guarded"),
		LeaseToken:      l1.Token,
		FenceEpoch:      l1.Epoch,
	})
	if err != nil {
		t.Fatalf("CAS leased err = %v", err)
	}

	// Re-fence leased without writing a new value; epoch on entry must advance on reopen too.
	l2, err := s.FenceLease(ctx, cas.FenceRequest{
		Key:   "leased",
		Owner: "owner-2",
		TTL:   30 * time.Second,
	})
	if err != nil {
		t.Fatalf("FenceLease l2 err = %v", err)
	}

	// Direct FenceEpoch without lease.
	eDirect, err := s.CompareAndSwap(ctx, cas.CASRequest{
		Key:             "direct",
		ExpectedVersion: 0,
		Value:           []byte("direct-v1"),
		FenceEpoch:      5,
	})
	if err != nil {
		t.Fatalf("CAS direct err = %v", err)
	}

	if err := s.Engine().Compact(); err != nil {
		t.Fatalf("Compact err = %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close err = %v", err)
	}

	// Reopen via NewCASStore(Open(dir)) as well as OpenCASStore.
	eng, err := wal.Open(dir)
	if err != nil {
		t.Fatalf("wal.Open reopen err = %v", err)
	}
	reopened := wal.NewCASStore(eng)
	defer func() { _ = reopened.Close() }()

	gotPlain, err := reopened.Get(ctx, "plain")
	if err != nil {
		t.Fatalf("reopened.Get(plain) err = %v", err)
	}
	if gotPlain.Version != 2 || !bytes.Equal(gotPlain.Value, []byte("v2")) || !gotPlain.UpdatedAt.Equal(e2.UpdatedAt) || gotPlain.UpdatedAt.Before(e1.UpdatedAt) {
		t.Fatalf("reopened plain = %+v, want v2 UpdatedAt=%v", gotPlain, e2.UpdatedAt)
	}

	gotEmpty, err := reopened.Get(ctx, "empty")
	if err != nil || gotEmpty.Version != 1 || gotEmpty.Value == nil || len(gotEmpty.Value) != 0 {
		t.Fatalf("reopened empty = (%+v, %v), want v1 non-nil empty slice", gotEmpty, err)
	}

	gotLeased, err := reopened.Get(ctx, "leased")
	if err != nil {
		t.Fatalf("reopened.Get(leased) err = %v", err)
	}
	if gotLeased.Version != 1 || gotLeased.Epoch != l2.Epoch || !bytes.Equal(gotLeased.Value, []byte("guarded")) || !gotLeased.UpdatedAt.Equal(eLeased.UpdatedAt) {
		t.Fatalf("reopened leased = %+v, want v1 epoch=%d UpdatedAt=%v", gotLeased, l2.Epoch, eLeased.UpdatedAt)
	}

	// Stale lease l1 must fail with ErrFenced after reopen.
	if _, err := reopened.CompareAndSwap(ctx, cas.CASRequest{
		Key:             "leased",
		ExpectedVersion: 1,
		Value:           []byte("stale"),
		LeaseToken:      l1.Token,
		FenceEpoch:      l1.Epoch,
	}); !errors.Is(err, cas.ErrFenced) {
		t.Fatalf("stale l1 CAS after reopen err = %v, want ErrFenced", err)
	}
	// Active lease l2 succeeds after reopen.
	if _, err := reopened.CompareAndSwap(ctx, cas.CASRequest{
		Key:             "leased",
		ExpectedVersion: 1,
		Value:           []byte("guarded-2"),
		LeaseToken:      l2.Token,
		FenceEpoch:      l2.Epoch,
	}); err != nil {
		t.Fatalf("valid l2 CAS after reopen err = %v", err)
	}

	// Direct epoch state must remain lease-free and fenced at epoch 5 after reopen.
	gotDirect, err := reopened.Get(ctx, "direct")
	if err != nil || gotDirect.Epoch != 5 || !gotDirect.UpdatedAt.Equal(eDirect.UpdatedAt) {
		t.Fatalf("reopened direct = (%+v, %v), want epoch=5", gotDirect, err)
	}
	if _, err := reopened.CompareAndSwap(ctx, cas.CASRequest{
		Key:             "direct",
		ExpectedVersion: 1,
		Value:           []byte("stale"),
		FenceEpoch:      4,
	}); !errors.Is(err, cas.ErrFenced) {
		t.Fatalf("stale direct CAS after reopen err = %v, want ErrFenced", err)
	}
	if _, err := reopened.CompareAndSwap(ctx, cas.CASRequest{
		Key:             "direct",
		ExpectedVersion: 1,
		Value:           []byte("bogus-tok"),
		LeaseToken:      "tok",
		FenceEpoch:      5,
	}); !errors.Is(err, cas.ErrInvalidLease) {
		t.Fatalf("direct CAS with bogus token after reopen err = %v, want ErrInvalidLease", err)
	}
	if _, err := reopened.CompareAndSwap(ctx, cas.CASRequest{
		Key:             "direct",
		ExpectedVersion: 1,
		Value:           []byte("direct-v2"),
		FenceEpoch:      6,
	}); err != nil {
		t.Fatalf("valid direct CAS after reopen err = %v", err)
	}

	// FenceLease after direct epoch advances monotonically past 6.
	lDirect, err := reopened.FenceLease(ctx, cas.FenceRequest{
		Key:   "direct",
		Owner: "o",
		TTL:   5 * time.Second,
	})
	if err != nil || lDirect.Epoch <= 6 {
		t.Fatalf("FenceLease after direct reopen = (%+v, %v), want Epoch > 6", lDirect, err)
	}
}

func TestCASStoreNilEngineAndNilContextAndEpochOverflow(t *testing.T) {
	var nilStore *wal.CASStore
	if err := nilStore.Close(); err != nil {
		t.Fatalf("nilStore.Close() = %v", err)
	}
	if _, err := nilStore.Get(context.Background(), "k"); !errors.Is(err, cas.ErrClosed) {
		t.Fatalf("nilStore.Get() = %v, want ErrClosed", err)
	}

	wrappedNil := wal.NewCASStore(nil)
	if wrappedNil.Engine() != nil {
		t.Fatalf("wrappedNil.Engine() = %v, want nil", wrappedNil.Engine())
	}
	if _, err := wrappedNil.BatchGet(context.Background(), []string{"k"}); !errors.Is(err, cas.ErrClosed) {
		t.Fatalf("wrappedNil.BatchGet() = %v, want ErrClosed", err)
	}

	s, err := wal.OpenCASStore(t.TempDir())
	if err != nil {
		t.Fatalf("OpenCASStore err = %v", err)
	}
	defer func() { _ = s.Close() }()

	// Nil context is tolerated gracefully.
	var nilCtx context.Context
	if _, err := s.CompareAndSwap(nilCtx, cas.CASRequest{Key: "k", Value: []byte("v")}); err != nil {
		t.Fatalf("CompareAndSwap(nilCtx) err = %v", err)
	}
	if _, err := s.Get(nilCtx, "k"); err != nil {
		t.Fatalf("Get(nilCtx) err = %v", err)
	}

	// MaxUint64 epoch overflow protection.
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
