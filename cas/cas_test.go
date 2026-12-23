package cas

import (
	"bytes"
	"errors"
	"testing"
	"time"
)

func TestSentinelErrorsDistinct(t *testing.T) {
	sentinels := []error{
		ErrNotFound,
		ErrCASMismatch,
		ErrFenced,
		ErrInvalidKey,
		ErrInvalidLease,
		ErrClosed,
	}
	for i, err := range sentinels {
		if err == nil {
			t.Fatalf("sentinel[%d] is nil", i)
		}
		for j, other := range sentinels {
			if i != j && errors.Is(err, other) {
				t.Fatalf("sentinel %v unexpectedly matches %v", err, other)
			}
		}
	}
}

func TestValidateKey(t *testing.T) {
	valid := []string{"k", "a/b/c", "pg:lock:1", " ", "日本語"}
	for _, k := range valid {
		if err := ValidateKey(k); err != nil {
			t.Fatalf("ValidateKey(%q) = %v, want nil", k, err)
		}
	}

	invalid := []string{"", "\x00", "a\x00b", string([]byte{0xff, 0xfe})}
	for _, k := range invalid {
		if err := ValidateKey(k); !errors.Is(err, ErrInvalidKey) {
			t.Fatalf("ValidateKey(%q) = %v, want ErrInvalidKey", k, err)
		}
	}
}

func TestValidateFenceRequest(t *testing.T) {
	if err := ValidateFenceRequest(FenceRequest{Key: "k", Owner: "o1", TTL: time.Second}); err != nil {
		t.Fatalf("valid FenceRequest err = %v", err)
	}
	if err := ValidateFenceRequest(FenceRequest{Key: "", Owner: "o1", TTL: time.Second}); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("empty key err = %v, want ErrInvalidKey", err)
	}
	if err := ValidateFenceRequest(FenceRequest{Key: "k", Owner: "", TTL: time.Second}); !errors.Is(err, ErrInvalidLease) {
		t.Fatalf("empty owner err = %v, want ErrInvalidLease", err)
	}
	for _, ttl := range []time.Duration{0, -time.Nanosecond} {
		if err := ValidateFenceRequest(FenceRequest{Key: "k", Owner: "o1", TTL: ttl}); !errors.Is(err, ErrInvalidLease) {
			t.Fatalf("ttl=%v err = %v, want ErrInvalidLease", ttl, err)
		}
	}
}

func TestDefensiveCopyHelpers(t *testing.T) {
	if got := CloneBytes(nil); got != nil {
		t.Fatalf("CloneBytes(nil) = %#v, want nil", got)
	}

	emptyWithCap := make([]byte, 0, 8)
	clonedEmpty := CloneBytes(emptyWithCap)
	if clonedEmpty == nil || len(clonedEmpty) != 0 {
		t.Fatalf("CloneBytes(empty) = %#v, want non-nil empty", clonedEmpty)
	}
	_ = append(emptyWithCap, 'a')
	if cap(clonedEmpty) != 0 {
		t.Fatalf("clonedEmpty cap = %d, want 0 (detached backing array)", cap(clonedEmpty))
	}

	orig := []byte("hello")
	now := time.Now().UTC()
	e := Entry{Key: "k", Value: orig, Version: 2, Epoch: 3, UpdatedAt: now}
	ec := e.Clone()
	orig[0] = 'X'
	if !bytes.Equal(ec.Value, []byte("hello")) || ec.Key != "k" || ec.Version != 2 || ec.Epoch != 3 || !ec.UpdatedAt.Equal(now) {
		t.Fatalf("Entry.Clone() corrupted: %+v", ec)
	}

	reqOrig := []byte("world")
	req := CASRequest{Key: "k", ExpectedVersion: 1, Value: reqOrig, LeaseToken: "tok", FenceEpoch: 4}
	rc := req.Clone()
	reqOrig[0] = 'Y'
	if !bytes.Equal(rc.Value, []byte("world")) || rc.LeaseToken != "tok" || rc.FenceEpoch != 4 {
		t.Fatalf("CASRequest.Clone() corrupted: %+v", rc)
	}
}
