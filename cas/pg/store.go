package pg

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"

	"github.com/WillBeebe/pgwire/cas"
	"github.com/WillBeebe/pgwire/cas/internal/faricas"
	"github.com/WillBeebe/pgwire/oids"
	"github.com/WillBeebe/pgwire/wire"
)

var _ cas.Store = (*Store)(nil)

var (
	binaryFormatCodes = []int16{wire.FormatBinary}
	getParamOIDs      = []uint32{uint32(oids.Text)}
	casParamOIDs      = []uint32{
		uint32(oids.Text),
		uint32(oids.Bytea),
		uint32(oids.Int8),
		uint32(oids.Text),
		uint32(oids.Int8),
	}
	fenceParamOIDs = []uint32{
		uint32(oids.Text),
		uint32(oids.Text),
		uint32(oids.Text),
		uint32(oids.Int8),
		uint32(oids.Int8),
	}
)

// Store implements cas.Store directly over PostgreSQL wire protocol v3 using
// single-RTT pipelined extended queries (Parse + Bind + Execute + Sync in one
// TCP write per operation). Store is safe for concurrent use.
type Store struct {
	pool           *connPool
	tableIdent     string
	ddlSQL         string
	getSQL         string
	batchGetPrefix string
	casSQL         string
	fenceSQL       string
}

// Open connects to PostgreSQL using cfg, negotiates TLS and authentication
// (including SCRAM-SHA-256, MD5, cleartext, and trust), and returns an initialized
// single-RTT Store. Call EnsureSchema before using a freshly provisioned database.
func Open(ctx context.Context, cfg Config) (*Store, error) {
	ctx = normalizeCtx(ctx)
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	identOut, err := faricas.TryPgQuoteTableIdent([]byte(cfg.Table))
	if err != nil {
		return nil, fmt.Errorf("pg: invalid table name: %w", err)
	}
	if !identOut.Ok {
		return nil, errors.New(identOut.ErrMsg)
	}
	tableIdent := identOut.Ident

	sqls, err := faricas.TryPgBuildSqls(tableIdent)
	if err != nil {
		return nil, fmt.Errorf("pg: build sql: %w", err)
	}
	if !sqls.Ok {
		return nil, errors.New(sqls.ErrMsg)
	}

	pool, err := newConnPool(cfg)
	if err != nil {
		return nil, err
	}

	// Warm one connection upfront so the initial handshake completes during Open
	// and subsequent Store calls require only 1 RTT.
	c, err := pool.acquire(ctx)
	if err != nil {
		_ = pool.close()
		return nil, err
	}
	pool.release(c, false)

	return &Store{
		pool:           pool,
		tableIdent:     tableIdent,
		ddlSQL:         sqls.DdlSql,
		getSQL:         sqls.GetSql,
		batchGetPrefix: sqls.BatchGetPrefix,
		casSQL:         sqls.CasSql,
		fenceSQL:       sqls.FenceSql,
	}, nil
}

// Close closes all pooled PostgreSQL connections cleanly. Subsequent Store
// calls fail with cas.ErrClosed. Close is idempotent.
func (s *Store) Close() error {
	if s == nil || s.pool == nil {
		return nil
	}
	return s.pool.close()
}

// EnsureSchema executes the idempotent CAS table DDL in a single RTT.
func (s *Store) EnsureSchema(ctx context.Context) error {
	ctx = normalizeCtx(ctx)
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.pool.isClosed() {
		return cas.ErrClosed
	}
	_, err := s.pool.execSingleRTT(ctx, s.ddlSQL, nil, nil, nil, nil)
	return err
}

// Get retrieves the current Entry for key in 1 RTT, or returns cas.ErrNotFound.
func (s *Store) Get(ctx context.Context, key string) (cas.Entry, error) {
	ctx = normalizeCtx(ctx)
	if err := ctx.Err(); err != nil {
		return cas.Entry{}, err
	}
	if s.pool.isClosed() {
		return cas.Entry{}, cas.ErrClosed
	}
	if err := cas.ValidateKey(key); err != nil {
		return cas.Entry{}, err
	}

	keyBytes, err := oids.EncodeText(key, oids.FormatBinary)
	if err != nil {
		return cas.Entry{}, err
	}

	res, err := s.pool.execSingleRTT(
		ctx,
		s.getSQL,
		getParamOIDs,
		[][]byte{keyBytes},
		binaryFormatCodes,
		binaryFormatCodes,
	)
	if err != nil {
		return cas.Entry{}, err
	}
	if len(res.rows) == 0 {
		return cas.Entry{}, cas.ErrNotFound
	}
	if len(res.rows) != 1 {
		return cas.Entry{}, fmt.Errorf("pg: Get expected 1 row, got %d", len(res.rows))
	}
	return decodeEntryCols(res.rows[0], res.colFormats)
}

// BatchGet retrieves entries for all existing keys in keys in 1 RTT.
// Missing keys are omitted without error.
func (s *Store) BatchGet(ctx context.Context, keys []string) (map[string]cas.Entry, error) {
	ctx = normalizeCtx(ctx)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if s.pool.isClosed() {
		return nil, cas.ErrClosed
	}
	for _, k := range keys {
		if err := cas.ValidateKey(k); err != nil {
			return nil, err
		}
	}
	if len(keys) == 0 {
		return make(map[string]cas.Entry), nil
	}

	uniqueKeys := make([]string, 0, len(keys))
	seen := make(map[string]struct{}, len(keys))
	for _, k := range keys {
		if _, ok := seen[k]; ok {
			continue
		}
		seen[k] = struct{}{}
		uniqueKeys = append(uniqueKeys, k)
	}
	if !faricas.PgCheckBatchUniqueCount(int64(len(uniqueKeys))) {
		return nil, fmt.Errorf("pg: BatchGet unique key count %d exceeds wire int16 limit %d", len(uniqueKeys), math.MaxInt16)
	}

	var sqlBuf strings.Builder
	sqlBuf.Grow(len(s.batchGetPrefix) + len(uniqueKeys)*5 + 1)
	sqlBuf.WriteString(s.batchGetPrefix)

	paramOIDs := make([]uint32, len(uniqueKeys))
	params := make([][]byte, len(uniqueKeys))
	for i, k := range uniqueKeys {
		if i > 0 {
			sqlBuf.WriteString(", ")
		}
		sqlBuf.WriteByte('$')
		sqlBuf.WriteString(strconv.Itoa(i + 1))

		paramOIDs[i] = uint32(oids.Text)
		b, err := oids.EncodeText(k, oids.FormatBinary)
		if err != nil {
			return nil, err
		}
		params[i] = b
	}
	sqlBuf.WriteByte(')')

	res, err := s.pool.execSingleRTT(
		ctx,
		sqlBuf.String(),
		paramOIDs,
		params,
		binaryFormatCodes,
		binaryFormatCodes,
	)
	if err != nil {
		return nil, err
	}

	out := make(map[string]cas.Entry, len(res.rows))
	for _, row := range res.rows {
		entry, err := decodeEntryCols(row, res.colFormats)
		if err != nil {
			return nil, err
		}
		out[entry.Key] = entry
	}
	return out, nil
}

// CompareAndSwap atomically validates fencing/lease state and ExpectedVersion
// for req.Key and commits the value update in 1 RTT.
func (s *Store) CompareAndSwap(ctx context.Context, req cas.CASRequest) (cas.Entry, error) {
	ctx = normalizeCtx(ctx)
	if err := ctx.Err(); err != nil {
		return cas.Entry{}, err
	}
	if s.pool.isClosed() {
		return cas.Entry{}, cas.ErrClosed
	}
	casChk, err := faricas.TryPgEvalCasRequest([]byte(req.Key), req.ExpectedVersion, req.FenceEpoch)
	if err != nil {
		return cas.Entry{}, cas.ErrInvalidKey
	}
	if !casChk.Ok {
		if casChk.ErrCode == 3 {
			return cas.Entry{}, fmt.Errorf("%w: fence epoch %d exceeds int64 max", cas.ErrFenced, req.FenceEpoch)
		}
		return cas.Entry{}, cas.ErrInvalidKey
	}
	expectedVerParam := casChk.ExpectedVerParam

	keyBytes, err := oids.EncodeText(req.Key, oids.FormatBinary)
	if err != nil {
		return cas.Entry{}, err
	}
	valBytes, err := oids.EncodeBytea(req.Value, oids.FormatBinary)
	if err != nil {
		return cas.Entry{}, err
	}
	expVerBytes, err := oids.EncodeInt8(expectedVerParam, oids.FormatBinary)
	if err != nil {
		return cas.Entry{}, err
	}
	tokenBytes, err := oids.EncodeText(req.LeaseToken, oids.FormatBinary)
	if err != nil {
		return cas.Entry{}, err
	}
	epochBytes, err := oids.EncodeInt8(int64(req.FenceEpoch), oids.FormatBinary)
	if err != nil {
		return cas.Entry{}, err
	}

	params := [][]byte{keyBytes, valBytes, expVerBytes, tokenBytes, epochBytes}
	res, err := s.pool.execSingleRTT(
		ctx,
		s.casSQL,
		casParamOIDs,
		params,
		binaryFormatCodes,
		binaryFormatCodes,
	)
	if err != nil {
		return cas.Entry{}, err
	}
	if len(res.rows) != 1 {
		return cas.Entry{}, fmt.Errorf("pg: CompareAndSwap expected 1 status row, got %d", len(res.rows))
	}
	row := res.rows[0]
	if len(row) != 6 {
		return cas.Entry{}, fmt.Errorf("pg: CompareAndSwap expected 6 columns, got %d", len(row))
	}

	status, err := oids.DecodeText(row[0], colFormat(res.colFormats, 0))
	if err != nil {
		return cas.Entry{}, fmt.Errorf("pg: decode CompareAndSwap status: %w", err)
	}

	statusCode, err := faricas.TryPgMapCasStatus([]byte(status))
	if err != nil {
		return cas.Entry{}, fmt.Errorf("pg: unexpected CompareAndSwap status %q", status)
	}
	switch statusCode {
	case 0:
		return decodeEntryCols(row[1:], tailFormats(res.colFormats, 1))
	case 3:
		return cas.Entry{}, cas.ErrFenced
	case 5:
		return cas.Entry{}, cas.ErrInvalidLease
	case 2:
		return cas.Entry{}, cas.ErrCASMismatch
	default:
		return cas.Entry{}, fmt.Errorf("pg: unexpected CompareAndSwap status %q", status)
	}
}

// FenceLease atomically advances the monotonic fencing epoch for req.Key and
// grants a new Lease with a unique Token in 1 RTT.
func (s *Store) FenceLease(ctx context.Context, req cas.FenceRequest) (cas.Lease, error) {
	ctx = normalizeCtx(ctx)
	if err := ctx.Err(); err != nil {
		return cas.Lease{}, err
	}
	if s.pool.isClosed() {
		return cas.Lease{}, cas.ErrClosed
	}
	fenceChk, err := faricas.TryPgEvalFenceRequest([]byte(req.Key), []byte(req.Owner), req.MinEpoch, int64(req.TTL))
	if err != nil {
		return cas.Lease{}, cas.ErrInvalidKey
	}
	if !fenceChk.Ok {
		switch fenceChk.ErrCode {
		case 4:
			return cas.Lease{}, cas.ErrInvalidKey
		case 3:
			return cas.Lease{}, fmt.Errorf("%w: min epoch %d exceeds int64 max", cas.ErrFenced, req.MinEpoch)
		default:
			return cas.Lease{}, cas.ErrInvalidLease
		}
	}

	token, err := generateToken()
	if err != nil {
		return cas.Lease{}, err
	}

	ttlMicros := fenceChk.TtlMicros

	keyBytes, err := oids.EncodeText(req.Key, oids.FormatBinary)
	if err != nil {
		return cas.Lease{}, err
	}
	ownerBytes, err := oids.EncodeText(req.Owner, oids.FormatBinary)
	if err != nil {
		return cas.Lease{}, err
	}
	tokenBytes, err := oids.EncodeText(token, oids.FormatBinary)
	if err != nil {
		return cas.Lease{}, err
	}
	minEpochBytes, err := oids.EncodeInt8(int64(req.MinEpoch), oids.FormatBinary)
	if err != nil {
		return cas.Lease{}, err
	}
	ttlBytes, err := oids.EncodeInt8(ttlMicros, oids.FormatBinary)
	if err != nil {
		return cas.Lease{}, err
	}

	params := [][]byte{keyBytes, ownerBytes, tokenBytes, minEpochBytes, ttlBytes}
	res, err := s.pool.execSingleRTT(
		ctx,
		s.fenceSQL,
		fenceParamOIDs,
		params,
		binaryFormatCodes,
		binaryFormatCodes,
	)
	if err != nil {
		return cas.Lease{}, err
	}
	if len(res.rows) == 0 {
		return cas.Lease{}, cas.ErrFenced
	}
	if len(res.rows) != 1 {
		return cas.Lease{}, fmt.Errorf("pg: FenceLease expected 1 row, got %d", len(res.rows))
	}
	return decodeLeaseCols(res.rows[0], res.colFormats)
}

func decodeEntryCols(row [][]byte, colFormats []oids.Format) (cas.Entry, error) {
	if chk := faricas.PgValidateEntryCols(int64(len(row)), 0, 0); !chk.Ok {
		return cas.Entry{}, fmt.Errorf("pg: %s (%d)", chk.ErrMsg, len(row))
	}
	key, err := oids.DecodeText(row[0], colFormat(colFormats, 0))
	if err != nil {
		return cas.Entry{}, fmt.Errorf("pg: decode key: %w", err)
	}
	var val []byte
	if row[1] != nil {
		val, err = oids.DecodeBytea(row[1], colFormat(colFormats, 1))
		if err != nil {
			return cas.Entry{}, fmt.Errorf("pg: decode value: %w", err)
		}
	}
	ver, err := oids.DecodeInt8(row[2], colFormat(colFormats, 2))
	if err != nil {
		return cas.Entry{}, fmt.Errorf("pg: decode version: %w", err)
	}
	epoch, err := oids.DecodeInt8(row[3], colFormat(colFormats, 3))
	if err != nil {
		return cas.Entry{}, fmt.Errorf("pg: decode epoch: %w", err)
	}
	if chk := faricas.PgValidateEntryCols(5, ver, epoch); !chk.Ok {
		return cas.Entry{}, fmt.Errorf("pg: %s", chk.ErrMsg)
	}
	updatedAt, err := oids.DecodeTimestamptz(row[4], colFormat(colFormats, 4))
	if err != nil {
		return cas.Entry{}, fmt.Errorf("pg: decode updated_at: %w", err)
	}
	return cas.Entry{
		Key:       key,
		Value:     val,
		Version:   uint64(ver),
		Epoch:     uint64(epoch),
		UpdatedAt: updatedAt,
	}, nil
}

func decodeLeaseCols(row [][]byte, colFormats []oids.Format) (cas.Lease, error) {
	if chk := faricas.PgValidateLeaseCols(int64(len(row)), 1); !chk.Ok {
		return cas.Lease{}, fmt.Errorf("pg: %s (%d)", chk.ErrMsg, len(row))
	}
	key, err := oids.DecodeText(row[0], colFormat(colFormats, 0))
	if err != nil {
		return cas.Lease{}, fmt.Errorf("pg: decode lease key: %w", err)
	}
	owner, err := oids.DecodeText(row[1], colFormat(colFormats, 1))
	if err != nil {
		return cas.Lease{}, fmt.Errorf("pg: decode lease owner: %w", err)
	}
	epoch, err := oids.DecodeInt8(row[2], colFormat(colFormats, 2))
	if err != nil {
		return cas.Lease{}, fmt.Errorf("pg: decode lease epoch: %w", err)
	}
	if chk := faricas.PgValidateLeaseCols(5, epoch); !chk.Ok {
		return cas.Lease{}, fmt.Errorf("pg: %s %d", chk.ErrMsg, epoch)
	}
	token, err := oids.DecodeText(row[3], colFormat(colFormats, 3))
	if err != nil {
		return cas.Lease{}, fmt.Errorf("pg: decode lease token: %w", err)
	}
	expiresAt, err := oids.DecodeTimestamptz(row[4], colFormat(colFormats, 4))
	if err != nil {
		return cas.Lease{}, fmt.Errorf("pg: decode lease expires_at: %w", err)
	}
	return cas.Lease{
		Key:       key,
		Owner:     owner,
		Epoch:     uint64(epoch),
		Token:     token,
		ExpiresAt: expiresAt,
	}, nil
}

func colFormat(formats []oids.Format, idx int) oids.Format {
	if idx >= 0 && idx < len(formats) {
		return formats[idx]
	}
	return oids.FormatBinary
}

func tailFormats(formats []oids.Format, offset int) []oids.Format {
	if offset < 0 || offset >= len(formats) {
		return nil
	}
	return formats[offset:]
}

func normalizeCtx(ctx context.Context) context.Context {
	if ctx == nil {
		return context.Background()
	}
	return ctx
}

func generateToken() (string, error) {
	var buf [16]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", fmt.Errorf("pg: generate lease token: %w", err)
	}
	return hex.EncodeToString(buf[:]), nil
}
