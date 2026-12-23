package wal

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

const compactTmpPrefix = ".wal-compact-"

// Engine is a crash-safe, fsync-backed write-ahead log (WAL + Castagnoli CRC32C)
// storage engine implementing Store with atomic CAS, lease fencing, and
// atomic checkpoint compaction.
type Engine struct {
	mu            sync.RWMutex
	dir           string
	walPath       string
	file          *os.File
	offset        int64
	seq           uint64
	entries       map[string]Entry
	leases        map[string]Lease
	closed        bool
	maxRecordSize int
	now           func() time.Time
}

var _ Store = (*Engine)(nil)

// Open opens or initializes a crash-safe WAL Engine in dir.
// On open, it cleans up any leftover temporary compaction files, replays all
// committed frames while validating CRC32C checksums, truncates any torn EOF
// tail safely, and fails closed on mid-log corruption.
func Open(dir string, opts ...Option) (*Engine, error) {
	if dir == "" {
		return nil, fmt.Errorf("%w: empty WAL directory", ErrInvalidRequest)
	}
	cfg := defaultEngineConfig()
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}

	if err := ensureDir(dir); err != nil {
		return nil, err
	}
	if err := cleanupTempFiles(dir); err != nil {
		return nil, err
	}

	walPath := filepath.Join(dir, WALFileName)
	_, statErr := os.Stat(walPath)
	existed := statErr == nil
	if statErr != nil && !errors.Is(statErr, os.ErrNotExist) {
		return nil, statErr
	}

	f, err := os.OpenFile(walPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}

	e := &Engine{
		dir:           dir,
		walPath:       walPath,
		file:          f,
		entries:       make(map[string]Entry),
		leases:        make(map[string]Lease),
		maxRecordSize: cfg.maxRecordSize,
		now:           cfg.now,
	}

	if !existed {
		if err := f.Sync(); err != nil {
			_ = f.Close()
			return nil, err
		}
		if err := syncDir(dir); err != nil {
			_ = f.Close()
			return nil, err
		}
	}

	if err := e.replayLocked(); err != nil {
		_ = f.Close()
		return nil, err
	}

	return e, nil
}

// Path returns the path of the active WAL file.
func (e *Engine) Path() string {
	return e.walPath
}

// Stats returns a point-in-time snapshot of engine counters.
func (e *Engine) Stats() Stats {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return Stats{
		Seq:      e.seq,
		Entries:  len(e.entries),
		Leases:   len(e.leases),
		WALBytes: e.offset,
		WALPath:  e.walPath,
	}
}

// Get retrieves the current Entry for key, or ErrNotFound if absent.
func (e *Engine) Get(ctx context.Context, key string) (Entry, error) {
	if err := checkContext(ctx); err != nil {
		return Entry{}, err
	}
	if key == "" {
		return Entry{}, ErrInvalidKey
	}

	e.mu.RLock()
	defer e.mu.RUnlock()
	if e.closed {
		return Entry{}, ErrClosed
	}

	ent, ok := e.entries[key]
	if !ok {
		return Entry{}, ErrNotFound
	}
	return cloneEntry(ent), nil
}

// BatchGet retrieves entries for keys. Keys that do not exist are omitted from
// the returned map.
func (e *Engine) BatchGet(ctx context.Context, keys []string) (map[string]Entry, error) {
	if err := checkContext(ctx); err != nil {
		return nil, err
	}
	for _, k := range keys {
		if k == "" {
			return nil, ErrInvalidKey
		}
	}

	e.mu.RLock()
	defer e.mu.RUnlock()
	if e.closed {
		return nil, ErrClosed
	}

	out := make(map[string]Entry, len(keys))
	for _, k := range keys {
		if _, seen := out[k]; seen {
			continue
		}
		if ent, ok := e.entries[k]; ok {
			out[k] = cloneEntry(ent)
		}
	}
	return out, nil
}

// GetLease returns the current fencing Lease for key, or ErrNotFound if key
// has never been fenced.
func (e *Engine) GetLease(ctx context.Context, key string) (Lease, error) {
	if err := checkContext(ctx); err != nil {
		return Lease{}, err
	}
	if key == "" {
		return Lease{}, ErrInvalidKey
	}

	e.mu.RLock()
	defer e.mu.RUnlock()
	if e.closed {
		return Lease{}, ErrClosed
	}

	lease, ok := e.leases[key]
	if !ok {
		return Lease{}, ErrNotFound
	}
	return lease, nil
}

// CompareAndSwap atomically verifies lease fencing and ExpectedVersion for
// req.Key, appends a CRC32C-framed record to the WAL, calls f.Sync(), and
// updates in-memory state.
func (e *Engine) CompareAndSwap(ctx context.Context, req CASRequest) (Entry, error) {
	if err := checkContext(ctx); err != nil {
		return Entry{}, err
	}
	if req.Key == "" {
		return Entry{}, ErrInvalidKey
	}

	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed || e.file == nil {
		return Entry{}, ErrClosed
	}

	lease, hasLease := e.leases[req.Key]
	if err := e.checkFenceLocked(req, lease, hasLease); err != nil {
		return Entry{}, err
	}

	cur, exists := e.entries[req.Key]
	var curVer uint64
	if exists {
		curVer = cur.Version
	}
	if req.Delete && !exists {
		if req.ExpectedVersion != 0 {
			return Entry{}, fmt.Errorf("%w: key %q does not exist (expected version %d)", ErrCASConflict, req.Key, req.ExpectedVersion)
		}
		return Entry{}, ErrNotFound
	}
	if req.ExpectedVersion != curVer {
		return Entry{}, fmt.Errorf("%w: key %q expected version %d, got %d", ErrCASConflict, req.Key, req.ExpectedVersion, curVer)
	}

	nextSeq := e.seq + 1
	owner := req.Owner
	if owner == "" && hasLease {
		owner = lease.Owner
	}
	token := req.Token
	if token == "" && hasLease {
		token = lease.Token
	}

	var op recordOp
	var nextVer uint64
	var flags uint8
	var val []byte
	if req.Delete {
		op = opCASDelete
		nextVer = 0
		flags = flagNilValue
	} else {
		op = opCASPut
		nextVer = curVer + 1
		if req.Value == nil {
			flags = flagNilValue
		} else {
			val = slices.Clone(req.Value)
		}
	}

	rec := frameRecord{
		Op:           op,
		Flags:        flags,
		Seq:          nextSeq,
		Epoch:        req.Epoch,
		EntryVersion: nextVer,
		Key:          []byte(req.Key),
		Value:        val,
		Owner:        []byte(owner),
		Token:        []byte(token),
	}
	if err := e.appendFrameLocked(rec); err != nil {
		return Entry{}, err
	}

	e.seq = nextSeq
	if req.Delete {
		delete(e.entries, req.Key)
		return Entry{
			Key:   req.Key,
			Epoch: req.Epoch,
			Owner: owner,
			Token: token,
			Seq:   nextSeq,
		}, nil
	}

	ent := Entry{
		Key:     req.Key,
		Value:   val,
		Version: nextVer,
		Epoch:   req.Epoch,
		Owner:   owner,
		Token:   token,
		Seq:     nextSeq,
	}
	e.entries[req.Key] = ent
	return cloneEntry(ent), nil
}

// FenceLease atomically advances the fencing epoch for req.Key, persists the
// fence record with f.Sync(), and returns the resulting Lease.
func (e *Engine) FenceLease(ctx context.Context, req FenceRequest) (Lease, error) {
	if err := checkContext(ctx); err != nil {
		return Lease{}, err
	}
	if req.Key == "" {
		return Lease{}, ErrInvalidKey
	}
	if req.TTL < 0 {
		return Lease{}, fmt.Errorf("%w: negative lease TTL %s", ErrInvalidRequest, req.TTL)
	}

	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed || e.file == nil {
		return Lease{}, ErrClosed
	}

	curLease, exists := e.leases[req.Key]
	var curEpoch uint64
	if exists {
		curEpoch = curLease.Epoch
	}
	if req.CheckEpoch && req.ExpectedEpoch != curEpoch {
		return Lease{}, fmt.Errorf("%w: %w: expected epoch %d, got %d", ErrFenced, ErrCASConflict, req.ExpectedEpoch, curEpoch)
	}

	nextSeq := e.seq + 1
	nextEpoch := curEpoch + 1
	if req.MinEpoch > nextEpoch {
		nextEpoch = req.MinEpoch
	}

	token := req.Token
	if token == "" {
		token = generateFenceToken(nextEpoch, nextSeq)
	}

	var expiresAt time.Time
	var expiresAtNano int64
	if req.TTL > 0 {
		expiresAt = e.now().UTC().Add(req.TTL)
		expiresAtNano = expiresAt.UnixNano()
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
		return Lease{}, err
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
	return lease, nil
}

// Compact writes a deduplicated snapshot of all live entries and leases to a
// temporary WAL file, fsyncs it, atomically renames it over the active WAL,
// fsyncs the directory, and reopens the compacted WAL for subsequent appends.
func (e *Engine) Compact() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed || e.file == nil {
		return ErrClosed
	}

	records := e.snapshotRecordsLocked()
	tmpFile, err := os.CreateTemp(e.dir, compactTmpPrefix+"*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmpFile.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = tmpFile.Close()
			_ = os.Remove(tmpPath)
		}
	}()

	bw := bufio.NewWriterSize(tmpFile, 64*1024)
	var written int64
	for _, rec := range records {
		encoded, err := encodeFrame(rec, e.maxRecordSize)
		if err != nil {
			return err
		}
		n, err := bw.Write(encoded)
		written += int64(n)
		if err != nil {
			return err
		}
	}
	if err := bw.Flush(); err != nil {
		return err
	}
	if err := tmpFile.Sync(); err != nil {
		return err
	}
	if err := tmpFile.Close(); err != nil {
		return err
	}

	if err := os.Rename(tmpPath, e.walPath); err != nil {
		return err
	}
	cleanupTmp = false

	oldFile := e.file
	e.file = nil
	if oldFile != nil {
		_ = oldFile.Close()
	}

	if err := syncDir(e.dir); err != nil {
		e.closed = true
		return err
	}

	newFile, err := os.OpenFile(e.walPath, os.O_RDWR, 0o600)
	if err != nil {
		e.closed = true
		return err
	}
	if _, err := newFile.Seek(written, io.SeekStart); err != nil {
		_ = newFile.Close()
		e.closed = true
		return err
	}
	e.file = newFile
	e.offset = written
	return nil
}

// Sync flushes any buffered OS metadata for the active WAL file to disk.
func (e *Engine) Sync() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed || e.file == nil {
		return ErrClosed
	}
	return e.file.Sync()
}

// Close flushes and closes the underlying WAL file. Repeated calls are no-ops.
func (e *Engine) Close() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return nil
	}
	e.closed = true
	if e.file == nil {
		return nil
	}
	syncErr := e.file.Sync()
	closeErr := e.file.Close()
	e.file = nil
	if syncErr != nil {
		return syncErr
	}
	return closeErr
}

func (e *Engine) checkFenceLocked(req CASRequest, lease Lease, hasLease bool) error {
	if !hasLease || lease.Epoch == 0 {
		if req.Epoch != 0 {
			return fmt.Errorf("%w: key %q has no active epoch (got %d)", ErrFenced, req.Key, req.Epoch)
		}
		return nil
	}
	if req.Epoch != lease.Epoch {
		return fmt.Errorf("%w: key %q requires epoch %d, got %d", ErrFenced, req.Key, lease.Epoch, req.Epoch)
	}
	if req.Owner != "" && lease.Owner != "" && req.Owner != lease.Owner {
		return fmt.Errorf("%w: key %q owned by %q, got %q", ErrFenced, req.Key, lease.Owner, req.Owner)
	}
	if req.Token != "" && lease.Token != "" && req.Token != lease.Token {
		return fmt.Errorf("%w: key %q token mismatch", ErrFenced, req.Key)
	}
	if !lease.ExpiresAt.IsZero() && e.now().UTC().After(lease.ExpiresAt) {
		return fmt.Errorf("%w: %w", ErrFenced, ErrLeaseExpired)
	}
	return nil
}

func (e *Engine) appendFrameLocked(rec frameRecord) error {
	encoded, err := encodeFrame(rec, e.maxRecordSize)
	if err != nil {
		return err
	}
	prevOffset := e.offset
	if err := writeAll(e.file, encoded); err != nil {
		_ = e.file.Truncate(prevOffset)
		_, _ = e.file.Seek(prevOffset, io.SeekStart)
		return err
	}
	if err := e.file.Sync(); err != nil {
		_ = e.file.Truncate(prevOffset)
		_, _ = e.file.Seek(prevOffset, io.SeekStart)
		return err
	}
	e.offset += int64(len(encoded))
	return nil
}

func (e *Engine) replayLocked() error {
	info, err := e.file.Stat()
	if err != nil {
		return err
	}
	fileSize := info.Size()

	var offset int64
	for {
		rec, nextOffset, tornTail, err := readNextFrame(e.file, offset, fileSize, e.maxRecordSize)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		if tornTail {
			if err := e.file.Truncate(offset); err != nil {
				return err
			}
			if err := e.file.Sync(); err != nil {
				return err
			}
			break
		}
		if err := e.applyFrameLocked(rec, offset); err != nil {
			return err
		}
		offset = nextOffset
	}

	if _, err := e.file.Seek(offset, io.SeekStart); err != nil {
		return err
	}
	e.offset = offset
	return nil
}

func (e *Engine) applyFrameLocked(rec frameRecord, offset int64) error {
	if rec.Seq == 0 || rec.Seq <= e.seq {
		return fmt.Errorf("%w: non-monotonic seq %d after %d at offset %d", ErrCorruptLog, rec.Seq, e.seq, offset)
	}
	key := string(rec.Key)

	switch rec.Op {
	case opCASPut:
		if key == "" || rec.EntryVersion == 0 {
			return fmt.Errorf("%w: invalid CAS put record at offset %d", ErrCorruptLog, offset)
		}
		e.entries[key] = Entry{
			Key:     key,
			Value:   rec.Value,
			Version: rec.EntryVersion,
			Epoch:   rec.Epoch,
			Owner:   string(rec.Owner),
			Token:   string(rec.Token),
			Seq:     rec.Seq,
		}
	case opCASDelete:
		if key == "" {
			return fmt.Errorf("%w: invalid CAS delete record at offset %d", ErrCorruptLog, offset)
		}
		delete(e.entries, key)
	case opFence:
		if key == "" || rec.Epoch == 0 {
			return fmt.Errorf("%w: invalid fence record at offset %d", ErrCorruptLog, offset)
		}
		var expiresAt time.Time
		if rec.ExpiresAt > 0 {
			expiresAt = time.Unix(0, rec.ExpiresAt).UTC()
		}
		e.leases[key] = Lease{
			Key:       key,
			Epoch:     rec.Epoch,
			Owner:     string(rec.Owner),
			Token:     string(rec.Token),
			Seq:       rec.Seq,
			ExpiresAt: expiresAt,
		}
	case opCheckpoint:
		// Checkpoint barrier advances e.seq without modifying entries or leases.
	default:
		return fmt.Errorf("%w: unexpected op %d at offset %d", ErrCorruptLog, rec.Op, offset)
	}

	e.seq = rec.Seq
	return nil
}

func (e *Engine) snapshotRecordsLocked() []frameRecord {
	records := make([]frameRecord, 0, len(e.entries)+len(e.leases)+1)
	var maxRecSeq uint64

	for _, ent := range e.entries {
		var flags uint8
		if ent.Value == nil {
			flags = flagNilValue
		}
		records = append(records, frameRecord{
			Op:           opCASPut,
			Flags:        flags,
			Seq:          ent.Seq,
			Epoch:        ent.Epoch,
			EntryVersion: ent.Version,
			Key:          []byte(ent.Key),
			Value:        ent.Value,
			Owner:        []byte(ent.Owner),
			Token:        []byte(ent.Token),
		})
		if ent.Seq > maxRecSeq {
			maxRecSeq = ent.Seq
		}
	}

	for _, lease := range e.leases {
		var expiresAtNano int64
		if !lease.ExpiresAt.IsZero() {
			expiresAtNano = lease.ExpiresAt.UnixNano()
		}
		records = append(records, frameRecord{
			Op:        opFence,
			Flags:     flagNilValue,
			Seq:       lease.Seq,
			Epoch:     lease.Epoch,
			ExpiresAt: expiresAtNano,
			Key:       []byte(lease.Key),
			Owner:     []byte(lease.Owner),
			Token:     []byte(lease.Token),
		})
		if lease.Seq > maxRecSeq {
			maxRecSeq = lease.Seq
		}
	}

	sort.Slice(records, func(i, j int) bool {
		return records[i].Seq < records[j].Seq
	})

	if e.seq > maxRecSeq {
		records = append(records, frameRecord{
			Op:    opCheckpoint,
			Flags: flagNilValue,
			Seq:   e.seq,
		})
	}
	return records
}

func ensureDir(dir string) error {
	info, err := os.Stat(dir)
	if err == nil {
		if !info.IsDir() {
			return fmt.Errorf("%w: %q is not a directory", ErrInvalidRequest, dir)
		}
		return nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	return syncDir(filepath.Dir(filepath.Clean(dir)))
}

func cleanupTempFiles(dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	var removed bool
	for _, de := range entries {
		name := de.Name()
		if !de.IsDir() && strings.HasPrefix(name, compactTmpPrefix) && strings.HasSuffix(name, ".tmp") {
			if err := os.Remove(filepath.Join(dir, name)); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
			removed = true
		}
	}
	if removed {
		return syncDir(dir)
	}
	return nil
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	syncErr := d.Sync()
	closeErr := d.Close()
	if syncErr != nil {
		return syncErr
	}
	return closeErr
}

func writeAll(w io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := w.Write(data)
		data = data[n:]
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
	}
	return nil
}

func checkContext(ctx context.Context) error {
	if ctx == nil {
		return nil
	}
	return ctx.Err()
}

func cloneEntry(ent Entry) Entry {
	if ent.Value != nil {
		ent.Value = slices.Clone(ent.Value)
	}
	return ent
}

func generateFenceToken(epoch, seq uint64) string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("tok-%d-%d", epoch, seq)
	}
	return fmt.Sprintf("tok-%d-%d-%s", epoch, seq, hex.EncodeToString(b[:]))
}
