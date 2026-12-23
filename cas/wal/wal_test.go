package wal

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestStoreInterfaceCompliance(t *testing.T) {
	var _ Store = (*Engine)(nil)
}

func TestBasicOperationsAndValidation(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()

	eng, err := Open(dir)
	if err != nil {
		t.Fatalf("Open(%q): %v", dir, err)
	}
	defer func() { _ = eng.Close() }()

	if eng.Path() != filepath.Join(dir, WALFileName) {
		t.Fatalf("Path() = %q, want %q", eng.Path(), filepath.Join(dir, WALFileName))
	}

	// Empty key validations.
	if _, err := eng.Get(ctx, ""); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("Get empty key err = %v, want ErrInvalidKey", err)
	}
	if _, err := eng.BatchGet(ctx, []string{"ok", ""}); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("BatchGet empty key err = %v, want ErrInvalidKey", err)
	}
	if _, err := eng.CompareAndSwap(ctx, CASRequest{Key: ""}); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("CAS empty key err = %v, want ErrInvalidKey", err)
	}
	if _, err := eng.FenceLease(ctx, FenceRequest{Key: ""}); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("FenceLease empty key err = %v, want ErrInvalidKey", err)
	}

	// Get / Delete on missing key.
	if _, err := eng.Get(ctx, "missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Get missing err = %v, want ErrNotFound", err)
	}
	if _, err := eng.GetLease(ctx, "missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetLease missing err = %v, want ErrNotFound", err)
	}
	if _, err := eng.CompareAndSwap(ctx, CASRequest{Key: "missing", Delete: true}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Delete missing err = %v, want ErrNotFound", err)
	}
	if _, err := eng.CompareAndSwap(ctx, CASRequest{Key: "missing", ExpectedVersion: 1, Value: []byte("v")}); !errors.Is(err, ErrCASConflict) {
		t.Fatalf("CAS missing ExpectedVersion=1 err = %v, want ErrCASConflict", err)
	}

	// Insert with ExpectedVersion=0.
	inVal := []byte("alpha")
	e1, err := eng.CompareAndSwap(ctx, CASRequest{
		Key:   "k1",
		Value: inVal,
		Owner: "w1",
	})
	if err != nil {
		t.Fatalf("CAS insert k1: %v", err)
	}
	inVal[0] = 'X' // Mutate caller slice to verify defensive copy on write.
	if e1.Version != 1 || e1.Seq != 1 || string(e1.Value) != "alpha" || e1.Owner != "w1" {
		t.Fatalf("unexpected inserted entry: %+v", e1)
	}
	e1.Value[0] = 'Y' // Mutate returned slice to verify defensive copy on return.

	got, err := eng.Get(ctx, "k1")
	if err != nil {
		t.Fatalf("Get k1: %v", err)
	}
	if string(got.Value) != "alpha" || got.Version != 1 {
		t.Fatalf("Get k1 after caller mutations = %+v", got)
	}
	got.Value[0] = 'Z'
	got2, err := eng.Get(ctx, "k1")
	if err != nil || string(got2.Value) != "alpha" {
		t.Fatalf("Get k1 mutated internal slice: %+v, err=%v", got2, err)
	}

	// Duplicate insert fails with ErrCASConflict.
	if _, err := eng.CompareAndSwap(ctx, CASRequest{Key: "k1", ExpectedVersion: 0, Value: []byte("dup")}); !errors.Is(err, ErrCASConflict) {
		t.Fatalf("duplicate insert err = %v, want ErrCASConflict", err)
	}

	// Update with ExpectedVersion=1.
	e2, err := eng.CompareAndSwap(ctx, CASRequest{
		Key:             "k1",
		ExpectedVersion: 1,
		Value:           []byte("beta"),
	})
	if err != nil {
		t.Fatalf("CAS update k1: %v", err)
	}
	if e2.Version != 2 || e2.Seq != 2 || string(e2.Value) != "beta" {
		t.Fatalf("unexpected updated entry: %+v", e2)
	}

	// Insert empty non-nil value and nil value to test lossless preservation.
	if _, err := eng.CompareAndSwap(ctx, CASRequest{Key: "k-empty", Value: []byte{}}); err != nil {
		t.Fatalf("CAS k-empty: %v", err)
	}
	if _, err := eng.CompareAndSwap(ctx, CASRequest{Key: "k-nil", Value: nil}); err != nil {
		t.Fatalf("CAS k-nil: %v", err)
	}

	// BatchGet with present, missing, and duplicate keys.
	batch, err := eng.BatchGet(ctx, []string{"k1", "missing", "k1", "k-empty", "k-nil"})
	if err != nil {
		t.Fatalf("BatchGet: %v", err)
	}
	if len(batch) != 3 {
		t.Fatalf("BatchGet len = %d, want 3: %+v", len(batch), batch)
	}
	if string(batch["k1"].Value) != "beta" || batch["k1"].Version != 2 {
		t.Fatalf("BatchGet k1 = %+v", batch["k1"])
	}
	if batch["k-empty"].Value == nil || len(batch["k-empty"].Value) != 0 {
		t.Fatalf("BatchGet k-empty = %#v, want non-nil empty slice", batch["k-empty"].Value)
	}
	if batch["k-nil"].Value != nil {
		t.Fatalf("BatchGet k-nil = %#v, want nil slice", batch["k-nil"].Value)
	}

	// Empty BatchGet returns empty non-nil map.
	emptyBatch, err := eng.BatchGet(ctx, nil)
	if err != nil || emptyBatch == nil || len(emptyBatch) != 0 {
		t.Fatalf("BatchGet(nil) = %v, %v", emptyBatch, err)
	}

	// Delete with wrong version fails; right version succeeds.
	if _, err := eng.CompareAndSwap(ctx, CASRequest{Key: "k1", ExpectedVersion: 1, Delete: true}); !errors.Is(err, ErrCASConflict) {
		t.Fatalf("CAS delete wrong version err = %v, want ErrCASConflict", err)
	}
	if _, err := eng.CompareAndSwap(ctx, CASRequest{Key: "k1", ExpectedVersion: 2, Delete: true}); err != nil {
		t.Fatalf("CAS delete k1: %v", err)
	}
	if _, err := eng.Get(ctx, "k1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Get deleted k1 err = %v, want ErrNotFound", err)
	}

	// Cancelled context check.
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := eng.Get(cctx, "k-empty"); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled Get err = %v, want context.Canceled", err)
	}

	// Close idempotency and ErrClosed after close.
	if err := eng.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := eng.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	if _, err := eng.Get(ctx, "k-empty"); !errors.Is(err, ErrClosed) {
		t.Fatalf("Get after Close err = %v, want ErrClosed", err)
	}
	if _, err := eng.CompareAndSwap(ctx, CASRequest{Key: "k2", Value: []byte("x")}); !errors.Is(err, ErrClosed) {
		t.Fatalf("CAS after Close err = %v, want ErrClosed", err)
	}
	if _, err := eng.FenceLease(ctx, FenceRequest{Key: "k2", Owner: "o"}); !errors.Is(err, ErrClosed) {
		t.Fatalf("FenceLease after Close err = %v, want ErrClosed", err)
	}
	if err := eng.Compact(); !errors.Is(err, ErrClosed) {
		t.Fatalf("Compact after Close err = %v, want ErrClosed", err)
	}
}

func TestBinaryFrameCastagnoliFormat(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()

	eng, err := Open(dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	lease, err := eng.FenceLease(ctx, FenceRequest{
		Key:   "fkey",
		Owner: "owner-a",
		Token: "tok-a",
	})
	if err != nil {
		t.Fatalf("FenceLease: %v", err)
	}
	if _, err := eng.CompareAndSwap(ctx, CASRequest{
		Key:   "fkey",
		Value: []byte("payload-123"),
		Epoch: lease.Epoch,
		Owner: "owner-a",
		Token: "tok-a",
	}); err != nil {
		t.Fatalf("CAS: %v", err)
	}
	if err := eng.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	raw, err := os.ReadFile(filepath.Join(dir, WALFileName))
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}

	tbl := crc32.MakeTable(crc32.Castagnoli)
	off := 0
	for i := range 2 {
		if off+frameHeaderSize > len(raw) {
			t.Fatalf("frame %d truncated header", i)
		}
		hdr := raw[off : off+frameHeaderSize]
		if got := binary.BigEndian.Uint32(hdr[0:4]); got != walMagic {
			t.Fatalf("frame %d magic = 0x%x, want 0x%x", i, got, walMagic)
		}
		if got := binary.BigEndian.Uint16(hdr[4:6]); got != walFormatVersion {
			t.Fatalf("frame %d version = %d, want %d", i, got, walFormatVersion)
		}
		wantHdrCRC := crc32.Checksum(hdr[:56], tbl)
		gotHdrCRC := binary.BigEndian.Uint32(hdr[56:60])
		if wantHdrCRC != gotHdrCRC {
			t.Fatalf("frame %d header CRC mismatch", i)
		}
		kLen := int(binary.BigEndian.Uint32(hdr[40:44]))
		vLen := int(binary.BigEndian.Uint32(hdr[44:48]))
		oLen := int(binary.BigEndian.Uint32(hdr[48:52]))
		tLen := int(binary.BigEndian.Uint32(hdr[52:56]))
		payloadLen := kLen + vLen + oLen + tLen
		end := off + frameHeaderSize + payloadLen
		wantFullCRC := crc32.Checksum(raw[off:end], tbl)
		gotFullCRC := binary.BigEndian.Uint32(raw[end : end+frameCRCSize])
		if wantFullCRC != gotFullCRC {
			t.Fatalf("frame %d full Castagnoli CRC mismatch", i)
		}
		off = end + frameCRCSize
	}
	if off != len(raw) {
		t.Fatalf("decoded %d bytes, file size %d", off, len(raw))
	}
}

func TestCrashReopenPersistence(t *testing.T) {
	ctx := context.Background()
	dir := filepath.Join(t.TempDir(), "nested", "wal")

	eng, err := Open(dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	if _, err := eng.CompareAndSwap(ctx, CASRequest{Key: "a", Value: []byte("v1"), Owner: "o1"}); err != nil {
		t.Fatalf("put a: %v", err)
	}
	if _, err := eng.CompareAndSwap(ctx, CASRequest{Key: "a", ExpectedVersion: 1, Value: []byte("v2"), Owner: "o1"}); err != nil {
		t.Fatalf("update a: %v", err)
	}
	if _, err := eng.CompareAndSwap(ctx, CASRequest{Key: "b", Value: []byte("temp")}); err != nil {
		t.Fatalf("put b: %v", err)
	}
	if _, err := eng.CompareAndSwap(ctx, CASRequest{Key: "b", ExpectedVersion: 1, Delete: true}); err != nil {
		t.Fatalf("delete b: %v", err)
	}
	if _, err := eng.CompareAndSwap(ctx, CASRequest{Key: "empty", Value: []byte{}}); err != nil {
		t.Fatalf("put empty: %v", err)
	}
	if _, err := eng.CompareAndSwap(ctx, CASRequest{Key: "nilval", Value: nil}); err != nil {
		t.Fatalf("put nilval: %v", err)
	}
	l, err := eng.FenceLease(ctx, FenceRequest{Key: "fenced", Owner: "node-1", Token: "t1"})
	if err != nil {
		t.Fatalf("fence: %v", err)
	}
	if _, err := eng.CompareAndSwap(ctx, CASRequest{
		Key:   "fenced",
		Value: []byte("guarded"),
		Epoch: l.Epoch,
		Owner: "node-1",
		Token: "t1",
	}); err != nil {
		t.Fatalf("put fenced: %v", err)
	}

	wantA, _ := eng.Get(ctx, "a")
	wantEmpty, _ := eng.Get(ctx, "empty")
	wantNil, _ := eng.Get(ctx, "nilval")
	wantFenced, _ := eng.Get(ctx, "fenced")
	wantLease, _ := eng.GetLease(ctx, "fenced")
	wantStats := eng.Stats()

	if err := eng.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	reopened, err := Open(dir)
	if err != nil {
		t.Fatalf("Reopen: %v", err)
	}
	defer func() { _ = reopened.Close() }()

	if gotStats := reopened.Stats(); gotStats != wantStats {
		t.Fatalf("Stats after reopen = %+v, want %+v", gotStats, wantStats)
	}
	if _, err := reopened.Get(ctx, "b"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("deleted key b after reopen err = %v, want ErrNotFound", err)
	}
	for name, want := range map[string]Entry{
		"a":      wantA,
		"empty":  wantEmpty,
		"nilval": wantNil,
		"fenced": wantFenced,
	} {
		got, err := reopened.Get(ctx, name)
		if err != nil {
			t.Fatalf("reopened.Get(%q): %v", name, err)
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("reopened.Get(%q) = %#v, want %#v", name, got, want)
		}
	}
	gotLease, err := reopened.GetLease(ctx, "fenced")
	if err != nil || !reflect.DeepEqual(gotLease, wantLease) {
		t.Fatalf("reopened.GetLease = %#v (%v), want %#v", gotLease, err, wantLease)
	}

	// Continue writing after reopen and verify sequence & version continuity.
	updated, err := reopened.CompareAndSwap(ctx, CASRequest{
		Key:             "a",
		ExpectedVersion: wantA.Version,
		Value:           []byte("v3"),
	})
	if err != nil {
		t.Fatalf("update after reopen: %v", err)
	}
	if updated.Version != 3 || updated.Seq != wantStats.Seq+1 {
		t.Fatalf("updated after reopen = %+v, want Version=3 Seq=%d", updated, wantStats.Seq+1)
	}
}

func TestTornTailTruncation(t *testing.T) {
	ctx := context.Background()

	cases := []struct {
		name        string
		corruptTail func(t *testing.T, walPath string, validSize int64)
	}{
		{
			name: "torn_mid_header",
			corruptTail: func(t *testing.T, walPath string, validSize int64) {
				t.Helper()
				f, err := os.OpenFile(walPath, os.O_WRONLY|os.O_APPEND, 0o600)
				if err != nil {
					t.Fatal(err)
				}
				defer f.Close()
				if _, err := f.Write([]byte("PGWL\x00\x01partial-hdr")); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "torn_mid_payload",
			corruptTail: func(t *testing.T, walPath string, validSize int64) {
				t.Helper()
				// Cut the last record inside its payload (preserve valid records before it).
				info, err := os.Stat(walPath)
				if err != nil {
					t.Fatal(err)
				}
				cut := info.Size() - 10
				if cut <= validSize {
					t.Fatalf("unexpected cut size %d <= validSize %d", cut, validSize)
				}
				if err := os.Truncate(walPath, cut); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "torn_mid_crc_trailer",
			corruptTail: func(t *testing.T, walPath string, validSize int64) {
				t.Helper()
				info, err := os.Stat(walPath)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.Truncate(walPath, info.Size()-2); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "zero_preallocated_tail",
			corruptTail: func(t *testing.T, walPath string, validSize int64) {
				t.Helper()
				f, err := os.OpenFile(walPath, os.O_WRONLY|os.O_APPEND, 0o600)
				if err != nil {
					t.Fatal(err)
				}
				defer f.Close()
				if _, err := f.Write(make([]byte, 128)); err != nil {
					t.Fatal(err)
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			eng, err := Open(dir)
			if err != nil {
				t.Fatalf("Open: %v", err)
			}
			if _, err := eng.CompareAndSwap(ctx, CASRequest{Key: "k1", Value: []byte("v1")}); err != nil {
				t.Fatal(err)
			}
			if _, err := eng.CompareAndSwap(ctx, CASRequest{Key: "k2", Value: []byte("v2")}); err != nil {
				t.Fatal(err)
			}
			validSize := eng.Stats().WALBytes

			// Write a 3rd record that will be torn for mid_payload/mid_crc cases,
			// or stay intact when tail bytes are appended in the other cases.
			expectK3 := tc.name == "torn_mid_header" || tc.name == "zero_preallocated_tail"
			if _, err := eng.CompareAndSwap(ctx, CASRequest{Key: "k3", Value: []byte("long-value-for-torn-tail-test")}); err != nil {
				t.Fatal(err)
			}
			expectedValidSize := validSize
			if expectK3 {
				expectedValidSize = eng.Stats().WALBytes
			}
			walPath := eng.Path()
			if err := eng.Close(); err != nil {
				t.Fatal(err)
			}

			tc.corruptTail(t, walPath, validSize)

			reopened, err := Open(dir)
			if err != nil {
				t.Fatalf("Open after torn tail: %v", err)
			}
			defer func() { _ = reopened.Close() }()

			info, err := os.Stat(walPath)
			if err != nil {
				t.Fatal(err)
			}
			if info.Size() != expectedValidSize {
				t.Fatalf("truncated WAL size = %d, want %d", info.Size(), expectedValidSize)
			}

			if got, err := reopened.Get(ctx, "k1"); err != nil || string(got.Value) != "v1" {
				t.Fatalf("Get k1 = %+v, %v", got, err)
			}
			if got, err := reopened.Get(ctx, "k2"); err != nil || string(got.Value) != "v2" {
				t.Fatalf("Get k2 = %+v, %v", got, err)
			}
			_, k3Err := reopened.Get(ctx, "k3")
			if expectK3 && k3Err != nil {
				t.Fatalf("expected k3 intact, got err: %v", k3Err)
			}
			if !expectK3 && !errors.Is(k3Err, ErrNotFound) {
				t.Fatalf("expected torn k3 discarded, got err: %v", k3Err)
			}

			// New writes must append cleanly after truncation and survive another reopen.
			if _, err := reopened.CompareAndSwap(ctx, CASRequest{Key: "k4", Value: []byte("after-recovery")}); err != nil {
				t.Fatalf("CAS after torn recovery: %v", err)
			}
			if err := reopened.Close(); err != nil {
				t.Fatal(err)
			}
			reopened2, err := Open(dir)
			if err != nil {
				t.Fatalf("second reopen: %v", err)
			}
			defer func() { _ = reopened2.Close() }()
			if got, err := reopened2.Get(ctx, "k4"); err != nil || string(got.Value) != "after-recovery" {
				t.Fatalf("Get k4 after second reopen = %+v, %v", got, err)
			}
		})
	}
}

func TestMidLogCorruptionFailsClosed(t *testing.T) {
	ctx := context.Background()

	setupThreeRecords := func(t *testing.T) (dir string, walPath string, recOffsets []int64) {
		t.Helper()
		dir = t.TempDir()
		eng, err := Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		recOffsets = append(recOffsets, eng.Stats().WALBytes)
		if _, err := eng.CompareAndSwap(ctx, CASRequest{Key: "r1", Value: []byte("first-record-value")}); err != nil {
			t.Fatal(err)
		}
		recOffsets = append(recOffsets, eng.Stats().WALBytes)
		if _, err := eng.CompareAndSwap(ctx, CASRequest{Key: "r2", Value: []byte("second-record-value")}); err != nil {
			t.Fatal(err)
		}
		recOffsets = append(recOffsets, eng.Stats().WALBytes)
		if _, err := eng.CompareAndSwap(ctx, CASRequest{Key: "r3", Value: []byte("third-record-value")}); err != nil {
			t.Fatal(err)
		}
		walPath = eng.Path()
		if err := eng.Close(); err != nil {
			t.Fatal(err)
		}
		return dir, walPath, recOffsets
	}

	flipByteAt := func(t *testing.T, walPath string, pos int64) {
		t.Helper()
		data, err := os.ReadFile(walPath)
		if err != nil {
			t.Fatal(err)
		}
		data[pos] ^= 0x01
		if err := os.WriteFile(walPath, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("mid_log_payload_bit_flip", func(t *testing.T) {
		dir, walPath, offs := setupThreeRecords(t)
		flipByteAt(t, walPath, offs[1]+frameHeaderSize+3)
		if _, err := Open(dir); !errors.Is(err, ErrCorruptLog) {
			t.Fatalf("Open err = %v, want ErrCorruptLog", err)
		}
	})

	t.Run("mid_log_crc_bit_flip", func(t *testing.T) {
		dir, walPath, offs := setupThreeRecords(t)
		flipByteAt(t, walPath, offs[2]-1)
		if _, err := Open(dir); !errors.Is(err, ErrCorruptLog) {
			t.Fatalf("Open err = %v, want ErrCorruptLog", err)
		}
	})

	t.Run("mid_log_magic_bit_flip", func(t *testing.T) {
		dir, walPath, offs := setupThreeRecords(t)
		flipByteAt(t, walPath, offs[1])
		if _, err := Open(dir); !errors.Is(err, ErrCorruptLog) {
			t.Fatalf("Open err = %v, want ErrCorruptLog", err)
		}
	})

	t.Run("mid_log_header_value_len_high_bit_flip", func(t *testing.T) {
		// Flip MSB of ValueLen in record 2: tests that oversized/corrupted length
		// in header is caught by HeaderCRC32C and NOT mistaken for a torn EOF tail.
		dir, walPath, offs := setupThreeRecords(t)
		flipByteAt(t, walPath, offs[1]+44)
		if _, err := Open(dir); !errors.Is(err, ErrCorruptLog) {
			t.Fatalf("Open err = %v, want ErrCorruptLog", err)
		}
	})

	t.Run("mid_log_header_crc_bit_flip", func(t *testing.T) {
		dir, walPath, offs := setupThreeRecords(t)
		flipByteAt(t, walPath, offs[1]+57)
		if _, err := Open(dir); !errors.Is(err, ErrCorruptLog) {
			t.Fatalf("Open err = %v, want ErrCorruptLog", err)
		}
	})

	t.Run("mid_log_zeroed_record", func(t *testing.T) {
		dir, walPath, offs := setupThreeRecords(t)
		data, err := os.ReadFile(walPath)
		if err != nil {
			t.Fatal(err)
		}
		clear(data[offs[1]:offs[2]])
		if err := os.WriteFile(walPath, data, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Open(dir); !errors.Is(err, ErrCorruptLog) {
			t.Fatalf("Open err = %v, want ErrCorruptLog", err)
		}
	})

	t.Run("final_complete_record_payload_bit_flip", func(t *testing.T) {
		dir, walPath, offs := setupThreeRecords(t)
		flipByteAt(t, walPath, offs[2]+frameHeaderSize+2)
		if _, err := Open(dir); !errors.Is(err, ErrCorruptLog) {
			t.Fatalf("Open err = %v, want ErrCorruptLog", err)
		}
	})
}

func TestCompactionReplayAndCleanup(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()

	eng, err := Open(dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	// Create churn: 40 updates to one key, multiple temporary keys deleted, and a lease.
	var ver uint64
	payload := bytes.Repeat([]byte("chunk-"), 32)
	for i := range 40 {
		ent, err := eng.CompareAndSwap(ctx, CASRequest{
			Key:             "hot",
			ExpectedVersion: ver,
			Value:           append(bytes.Clone(payload), byte(i)),
		})
		if err != nil {
			t.Fatalf("hot update %d: %v", i, err)
		}
		ver = ent.Version
	}
	for i := range 20 {
		k := fmt.Sprintf("ephemeral-%d", i)
		if _, err := eng.CompareAndSwap(ctx, CASRequest{Key: k, Value: payload}); err != nil {
			t.Fatalf("put %s: %v", k, err)
		}
		if _, err := eng.CompareAndSwap(ctx, CASRequest{Key: k, ExpectedVersion: 1, Delete: true}); err != nil {
			t.Fatalf("delete %s: %v", k, err)
		}
	}
	lease, err := eng.FenceLease(ctx, FenceRequest{Key: "guarded", Owner: "holder-1", Token: "tok-1"})
	if err != nil {
		t.Fatalf("FenceLease: %v", err)
	}
	if _, err := eng.CompareAndSwap(ctx, CASRequest{
		Key:   "guarded",
		Value: []byte("safe"),
		Epoch: lease.Epoch,
		Owner: "holder-1",
		Token: "tok-1",
	}); err != nil {
		t.Fatalf("CAS guarded: %v", err)
	}

	beforeBytes := eng.Stats().WALBytes
	wantHot, _ := eng.Get(ctx, "hot")
	wantGuarded, _ := eng.Get(ctx, "guarded")
	wantSeq := eng.Stats().Seq

	if err := eng.Compact(); err != nil {
		t.Fatalf("Compact: %v", err)
	}

	afterBytes := eng.Stats().WALBytes
	if afterBytes >= beforeBytes/4 {
		t.Fatalf("expected significant compaction shrinkage: before=%d, after=%d", beforeBytes, afterBytes)
	}
	if eng.Stats().Seq != wantSeq {
		t.Fatalf("Seq changed across Compact: got %d, want %d", eng.Stats().Seq, wantSeq)
	}

	// Simulate interrupted temp compaction artifact left in dir before Close/Open.
	staleTmp := filepath.Join(dir, compactTmpPrefix+"leftover.tmp")
	if err := os.WriteFile(staleTmp, []byte("incomplete"), 0o600); err != nil {
		t.Fatalf("write stale tmp: %v", err)
	}

	// Post-compaction append before close.
	afterCompact, err := eng.CompareAndSwap(ctx, CASRequest{
		Key:             "hot",
		ExpectedVersion: wantHot.Version,
		Value:           []byte("post-compact"),
	})
	if err != nil {
		t.Fatalf("CAS post-compact: %v", err)
	}
	if err := eng.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	reopened, err := Open(dir)
	if err != nil {
		t.Fatalf("Reopen after Compact: %v", err)
	}
	defer func() { _ = reopened.Close() }()

	if _, err := os.Stat(staleTmp); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected stale tmp cleaned up on Open, stat err = %v", err)
	}

	gotHot, err := reopened.Get(ctx, "hot")
	if err != nil || !reflect.DeepEqual(gotHot, afterCompact) {
		t.Fatalf("Get hot = %+v (%v), want %+v", gotHot, err, afterCompact)
	}
	gotGuarded, err := reopened.Get(ctx, "guarded")
	if err != nil || !reflect.DeepEqual(gotGuarded, wantGuarded) {
		t.Fatalf("Get guarded = %+v (%v), want %+v", gotGuarded, err, wantGuarded)
	}
	if _, err := reopened.Get(ctx, "ephemeral-0"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ephemeral-0 deleted after compact+reopen, got err=%v", err)
	}

	// Compact when all entries are deleted (verifies checkpoint barrier preserves seq).
	if _, err := reopened.CompareAndSwap(ctx, CASRequest{Key: "hot", ExpectedVersion: gotHot.Version, Delete: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := reopened.CompareAndSwap(ctx, CASRequest{
		Key:             "guarded",
		ExpectedVersion: gotGuarded.Version,
		Delete:          true,
		Epoch:           lease.Epoch,
		Owner:           "holder-1",
		Token:           "tok-1",
	}); err != nil {
		t.Fatal(err)
	}
	seqBeforeEmptyCompact := reopened.Stats().Seq
	if err := reopened.Compact(); err != nil {
		t.Fatalf("Compact all-deleted: %v", err)
	}
	if err := reopened.Close(); err != nil {
		t.Fatal(err)
	}

	reopened2, err := Open(dir)
	if err != nil {
		t.Fatalf("Reopen all-deleted: %v", err)
	}
	defer func() { _ = reopened2.Close() }()
	if reopened2.Stats().Seq != seqBeforeEmptyCompact || reopened2.Stats().Entries != 0 || reopened2.Stats().Leases != 1 {
		t.Fatalf("unexpected stats after empty-entry compact+reopen: %+v (want Seq=%d)", reopened2.Stats(), seqBeforeEmptyCompact)
	}
}

func TestLeaseFencingAcrossReopen(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()

	now := time.Date(2026, 12, 23, 3, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	clock := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		mu.Lock()
		now = now.Add(d)
		mu.Unlock()
	}

	eng, err := Open(dir, WithClock(clock))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	// Unfenced write with non-zero epoch must fail.
	if _, err := eng.CompareAndSwap(ctx, CASRequest{Key: "lock-a", Value: []byte("bad"), Epoch: 1}); !errors.Is(err, ErrFenced) {
		t.Fatalf("CAS unfenced with non-zero epoch err = %v, want ErrFenced", err)
	}

	// Fence epoch 1 (auto-generated token).
	l1, err := eng.FenceLease(ctx, FenceRequest{Key: "lock-a", Owner: "node-1"})
	if err != nil {
		t.Fatalf("FenceLease 1: %v", err)
	}
	if l1.Epoch != 1 || l1.Owner != "node-1" || l1.Token == "" {
		t.Fatalf("unexpected lease 1: %+v", l1)
	}

	// Write succeeds under epoch 1.
	e1, err := eng.CompareAndSwap(ctx, CASRequest{
		Key:   "lock-a",
		Value: []byte("by-node-1"),
		Epoch: l1.Epoch,
		Owner: "node-1",
		Token: l1.Token,
	})
	if err != nil {
		t.Fatalf("CAS under lease 1: %v", err)
	}

	// CheckEpoch mismatch fails.
	if _, err := eng.FenceLease(ctx, FenceRequest{
		Key:           "lock-a",
		Owner:         "node-x",
		CheckEpoch:    true,
		ExpectedEpoch: 99,
	}); !errors.Is(err, ErrFenced) || !errors.Is(err, ErrCASConflict) {
		t.Fatalf("CheckEpoch mismatch err = %v, want ErrFenced+ErrCASConflict", err)
	}

	// Fence epoch 2 (fences out node-1).
	l2, err := eng.FenceLease(ctx, FenceRequest{
		Key:           "lock-a",
		Owner:         "node-2",
		CheckEpoch:    true,
		ExpectedEpoch: 1,
		TTL:           5 * time.Second,
	})
	if err != nil {
		t.Fatalf("FenceLease 2: %v", err)
	}
	if l2.Epoch != 2 || l2.Owner != "node-2" {
		t.Fatalf("unexpected lease 2: %+v", l2)
	}

	// Stale writer (epoch 1, epoch 0, wrong owner, wrong token, future epoch) rejected.
	staleReqs := []CASRequest{
		{Key: "lock-a", ExpectedVersion: e1.Version, Value: []byte("s1"), Epoch: 1, Owner: "node-1", Token: l1.Token},
		{Key: "lock-a", ExpectedVersion: e1.Version, Value: []byte("s2"), Epoch: 0},
		{Key: "lock-a", ExpectedVersion: e1.Version, Value: []byte("s3"), Epoch: 2, Owner: "node-1"},
		{Key: "lock-a", ExpectedVersion: e1.Version, Value: []byte("s4"), Epoch: 2, Owner: "node-2", Token: "wrong-token"},
		{Key: "lock-a", ExpectedVersion: e1.Version, Value: []byte("s5"), Epoch: 3},
	}
	for i, req := range staleReqs {
		if _, err := eng.CompareAndSwap(ctx, req); !errors.Is(err, ErrFenced) {
			t.Fatalf("stale req %d err = %v, want ErrFenced", i, err)
		}
	}

	// Close and reopen: lease 2 must STILL reject stale epoch 1 and accept valid epoch 2.
	if err := eng.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(dir, WithClock(clock))
	if err != nil {
		t.Fatalf("Reopen: %v", err)
	}
	defer func() { _ = reopened.Close() }()

	if _, err := reopened.CompareAndSwap(ctx, CASRequest{
		Key:             "lock-a",
		ExpectedVersion: e1.Version,
		Value:           []byte("stale-after-reopen"),
		Epoch:           1,
		Owner:           "node-1",
		Token:           l1.Token,
	}); !errors.Is(err, ErrFenced) {
		t.Fatalf("stale CAS after reopen err = %v, want ErrFenced", err)
	}

	e2, err := reopened.CompareAndSwap(ctx, CASRequest{
		Key:             "lock-a",
		ExpectedVersion: e1.Version,
		Value:           []byte("by-node-2"),
		Epoch:           l2.Epoch,
	})
	if err != nil {
		t.Fatalf("valid CAS after reopen: %v", err)
	}
	if string(e2.Value) != "by-node-2" || e2.Version != 2 {
		t.Fatalf("unexpected e2: %+v", e2)
	}

	// Advance clock past TTL: CAS must fail with ErrLeaseExpired & ErrFenced.
	advance(10 * time.Second)
	if _, err := reopened.CompareAndSwap(ctx, CASRequest{
		Key:             "lock-a",
		ExpectedVersion: e2.Version,
		Value:           []byte("expired"),
		Epoch:           l2.Epoch,
		Owner:           "node-2",
		Token:           l2.Token,
	}); !errors.Is(err, ErrLeaseExpired) || !errors.Is(err, ErrFenced) {
		t.Fatalf("expired CAS err = %v, want ErrLeaseExpired+ErrFenced", err)
	}

	// Re-fencing with MinEpoch=10 jumps epoch monotonically and survives compaction + reopen.
	l3, err := reopened.FenceLease(ctx, FenceRequest{
		Key:      "lock-a",
		Owner:    "node-3",
		MinEpoch: 10,
	})
	if err != nil {
		t.Fatalf("FenceLease 3: %v", err)
	}
	if l3.Epoch != 10 {
		t.Fatalf("l3.Epoch = %d, want 10", l3.Epoch)
	}
	if err := reopened.Compact(); err != nil {
		t.Fatal(err)
	}
	if err := reopened.Close(); err != nil {
		t.Fatal(err)
	}

	reopened2, err := Open(dir, WithClock(clock))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = reopened2.Close() }()

	if _, err := reopened2.CompareAndSwap(ctx, CASRequest{
		Key:             "lock-a",
		ExpectedVersion: e2.Version,
		Value:           []byte("stale-epoch-2"),
		Epoch:           2,
	}); !errors.Is(err, ErrFenced) {
		t.Fatalf("stale epoch 2 after compact+reopen err = %v, want ErrFenced", err)
	}
	e3, err := reopened2.CompareAndSwap(ctx, CASRequest{
		Key:             "lock-a",
		ExpectedVersion: e2.Version,
		Value:           []byte("by-node-3"),
		Epoch:           10,
		Owner:           "node-3",
		Token:           l3.Token,
	})
	if err != nil || string(e3.Value) != "by-node-3" || e3.Version != 3 {
		t.Fatalf("CAS under epoch 10 after compact+reopen = %+v, err=%v", e3, err)
	}
}

func TestConcurrentRaceSafety(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()

	eng, err := Open(dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = eng.Close() }()

	const (
		casWorkers = 6
		increments = 25
	)

	var wg sync.WaitGroup
	var totalSuccesses atomic.Int64

	// Concurrent CAS counter increments on a shared key.
	for g := range casWorkers {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for range increments {
				for {
					var expected uint64
					var curVal int
					ent, err := eng.Get(ctx, "counter")
					if err == nil {
						expected = ent.Version
						if _, err := fmt.Sscanf(string(ent.Value), "%d", &curVal); err != nil {
							t.Errorf("parse counter %q: %v", ent.Value, err)
							return
						}
					} else if !errors.Is(err, ErrNotFound) {
						t.Errorf("Get counter: %v", err)
						return
					}

					nextVal := []byte(fmt.Sprintf("%d", curVal+1))
					_, err = eng.CompareAndSwap(ctx, CASRequest{
						Key:             "counter",
						ExpectedVersion: expected,
						Value:           nextVal,
						Owner:           fmt.Sprintf("worker-%d", id),
					})
					if err == nil {
						totalSuccesses.Add(1)
						break
					}
					if !errors.Is(err, ErrCASConflict) {
						t.Errorf("unexpected CAS error: %v", err)
						return
					}
				}
			}
		}(g)
	}

	// Concurrent BatchGet readers.
	for range 3 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 40 {
				if _, err := eng.BatchGet(ctx, []string{"counter", "fenced-race", "missing"}); err != nil {
					t.Errorf("BatchGet: %v", err)
					return
				}
			}
		}()
	}

	// Concurrent fencing + fenced CAS attempts.
	for g := range 3 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			owner := fmt.Sprintf("fencer-%d", id)
			for range 15 {
				lease, err := eng.FenceLease(ctx, FenceRequest{Key: "fenced-race", Owner: owner})
				if err != nil {
					t.Errorf("FenceLease: %v", err)
					return
				}
				var expVer uint64
				if cur, err := eng.Get(ctx, "fenced-race"); err == nil {
					expVer = cur.Version
				}
				_, err = eng.CompareAndSwap(ctx, CASRequest{
					Key:             "fenced-race",
					ExpectedVersion: expVer,
					Value:           []byte(owner),
					Epoch:           lease.Epoch,
					Owner:           owner,
					Token:           lease.Token,
				})
				if err != nil && !errors.Is(err, ErrFenced) && !errors.Is(err, ErrCASConflict) {
					t.Errorf("fenced CAS unexpected err: %v", err)
					return
				}
			}
		}(g)
	}

	// Concurrent periodic compaction.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for range 5 {
			if err := eng.Compact(); err != nil {
				t.Errorf("Compact: %v", err)
				return
			}
			time.Sleep(2 * time.Millisecond)
		}
	}()

	wg.Wait()

	wantTotal := int64(casWorkers * increments)
	if totalSuccesses.Load() != wantTotal {
		t.Fatalf("totalSuccesses = %d, want %d", totalSuccesses.Load(), wantTotal)
	}

	finalEnt, err := eng.Get(ctx, "counter")
	if err != nil {
		t.Fatalf("final Get counter: %v", err)
	}
	if string(finalEnt.Value) != fmt.Sprintf("%d", wantTotal) || finalEnt.Version != uint64(wantTotal) {
		t.Fatalf("final counter = %+v, want Value=%d Version=%d", finalEnt, wantTotal, wantTotal)
	}

	if err := eng.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	reopened, err := Open(dir)
	if err != nil {
		t.Fatalf("Reopen after concurrent race test: %v", err)
	}
	defer func() { _ = reopened.Close() }()
	reopenedEnt, err := reopened.Get(ctx, "counter")
	if err != nil || !reflect.DeepEqual(reopenedEnt, finalEnt) {
		t.Fatalf("reopened counter = %+v (%v), want %+v", reopenedEnt, err, finalEnt)
	}
}

func TestOpenErrorsAndOptions(t *testing.T) {
	ctx := context.Background()

	if _, err := Open(""); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("Open empty dir err = %v, want ErrInvalidRequest", err)
	}

	notDir := filepath.Join(t.TempDir(), "regular-file")
	if err := os.WriteFile(notDir, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(notDir); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("Open file-as-dir err = %v, want ErrInvalidRequest", err)
	}

	dir := t.TempDir()
	eng, err := Open(dir, WithMaxRecordSize(32))
	if err != nil {
		t.Fatalf("Open with max record size: %v", err)
	}
	defer func() { _ = eng.Close() }()

	if _, err := eng.CompareAndSwap(ctx, CASRequest{Key: "k", Value: bytes.Repeat([]byte("a"), 40)}); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("oversized CAS err = %v, want ErrInvalidRequest", err)
	}
	if _, err := eng.FenceLease(ctx, FenceRequest{Key: "k", TTL: -time.Second}); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("negative TTL err = %v, want ErrInvalidRequest", err)
	}
	if err := eng.Sync(); err != nil {
		t.Fatalf("Sync: %v", err)
	}

	// Delete then re-insert with ExpectedVersion=0 starts fresh at Version=1.
	if _, err := eng.CompareAndSwap(ctx, CASRequest{Key: "re", Value: []byte("1")}); err != nil {
		t.Fatal(err)
	}
	if _, err := eng.CompareAndSwap(ctx, CASRequest{Key: "re", ExpectedVersion: 1, Delete: true}); err != nil {
		t.Fatal(err)
	}
	re, err := eng.CompareAndSwap(ctx, CASRequest{Key: "re", ExpectedVersion: 0, Value: []byte("2")})
	if err != nil || re.Version != 1 || string(re.Value) != "2" {
		t.Fatalf("re-insert after delete = %+v, err=%v", re, err)
	}
}
