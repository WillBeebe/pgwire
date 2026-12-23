package driver

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/WillBeebe/pgwire/auth"
	"github.com/WillBeebe/pgwire/wire"
)

var (
	_ driver.Conn               = (*conn)(nil)
	_ driver.ConnPrepareContext = (*conn)(nil)
	_ driver.ConnBeginTx        = (*conn)(nil)
	_ driver.ExecerContext      = (*conn)(nil)
	_ driver.QueryerContext     = (*conn)(nil)
	_ driver.Pinger             = (*conn)(nil)
	_ driver.SessionResetter    = (*conn)(nil)
	_ driver.Validator          = (*conn)(nil)
	_ driver.NamedValueChecker  = (*conn)(nil)
	_ driver.Stmt               = (*pgStmt)(nil)
	_ driver.StmtExecContext    = (*pgStmt)(nil)
	_ driver.StmtQueryContext   = (*pgStmt)(nil)
	_ driver.NamedValueChecker  = (*pgStmt)(nil)
	_ driver.Tx                 = (*pgTx)(nil)
	_ driver.Result             = (*pgResult)(nil)
)

const terminateWriteTimeout = 200 * time.Millisecond

type conn struct {
	netConn net.Conn
	reader  *wire.Reader
	writer  *wire.Writer
	cfg     *Config

	closed     atomic.Bool
	bad        atomic.Bool
	inQuery    atomic.Bool
	txStatus   atomic.Int32
	nextStmtID atomic.Uint64

	pid       int32
	secretKey int32

	paramsMu sync.RWMutex
	params   map[string]string
}

type ctxGuard struct {
	conn       *conn
	ctx        context.Context
	hasDL      bool
	cancelDone chan struct{}
	stop       func() bool
}

func (c *conn) beginCtxIO(ctx context.Context) (*ctxGuard, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	g := &ctxGuard{conn: c, ctx: ctx}
	if dl, ok := ctx.Deadline(); ok {
		g.hasDL = true
		if err := c.netConn.SetDeadline(dl); err != nil {
			c.markBad()
			if mapped, mappedOK := mapContextErr(ctx, true, err); mappedOK {
				return nil, mapped
			}
			return nil, err
		}
	}
	if ctx.Done() != nil {
		done := make(chan struct{})
		g.cancelDone = done
		g.stop = context.AfterFunc(ctx, func() {
			defer close(done)
			_ = c.netConn.SetDeadline(time.Now())
		})
	}
	return g, nil
}

func (g *ctxGuard) end() error {
	if g == nil || g.conn == nil {
		return nil
	}
	stopped := true
	if g.stop != nil {
		stopped = g.stop()
		if !stopped {
			<-g.cancelDone
		}
	}
	var deadlineErr error
	if g.stop != nil || g.hasDL {
		deadlineErr = g.conn.netConn.SetDeadline(time.Time{})
	}
	var ctxErr error
	if g.ctx != nil {
		ctxErr = g.ctx.Err()
	}
	if !stopped || ctxErr != nil || deadlineErr != nil {
		g.conn.markBad()
		if ctxErr != nil {
			return ctxErr
		}
		if !stopped {
			return context.Canceled
		}
		return deadlineErr
	}
	return nil
}

func dialAndConnect(ctx context.Context, cfg *Config) (*conn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if cfg == nil {
		var err error
		cfg, err = ParseDSN("")
		if err != nil {
			return nil, err
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	if cfg.ConnectTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, cfg.ConnectTimeout)
		defer cancel()
	}

	tlsCfg, err := buildTLSConfig(cfg)
	if err != nil {
		return nil, err
	}

	_, hasDL := ctx.Deadline()
	network, addr := resolveDialTarget(cfg)
	rawConn, err := (&net.Dialer{}).DialContext(ctx, network, addr)
	if err != nil {
		if mapped, ok := mapContextErr(ctx, hasDL, err); ok {
			return nil, mapped
		}
		return nil, err
	}

	netConn, err := auth.NegotiateTLS(ctx, rawConn, cfg.SSLMode, tlsCfg)
	if err != nil {
		_ = rawConn.Close()
		if mapped, ok := mapContextErr(ctx, hasDL, err); ok {
			return nil, mapped
		}
		return nil, err
	}

	c := &conn{
		netConn: netConn,
		reader:  wire.NewReader(netConn),
		writer:  wire.NewWriter(netConn),
		cfg:     cfg,
		params:  make(map[string]string),
	}

	if err := c.startup(ctx); err != nil {
		_ = c.Close()
		return nil, err
	}
	return c, nil
}

func resolveDialTarget(cfg *Config) (string, string) {
	if isUnixSocketHost(cfg.Host) {
		if strings.HasPrefix(cfg.Host, "@") || strings.Contains(cfg.Host, ".s.PGSQL.") {
			return "unix", cfg.Host
		}
		return "unix", filepath.Join(cfg.Host, ".s.PGSQL."+cfg.Port)
	}
	host := cfg.Host
	if cfg.HostAddr != "" {
		host = cfg.HostAddr
	}
	return "tcp", net.JoinHostPort(host, cfg.Port)
}

func (c *conn) startup(ctx context.Context) (retErr error) {
	params := make(map[string]string, len(c.cfg.StartupParams)+3)
	for k, v := range c.cfg.StartupParams {
		params[k] = v
	}
	if _, ok := params["client_encoding"]; !ok {
		params["client_encoding"] = "UTF8"
	}
	params["user"] = c.cfg.User
	if c.cfg.Database != "" {
		params["database"] = c.cfg.Database
	}

	guard, err := c.beginCtxIO(ctx)
	if err != nil {
		return err
	}
	defer func() {
		if endErr := guard.end(); endErr != nil && retErr == nil {
			retErr = endErr
		}
	}()

	if err := c.writer.WriteFrontend(&wire.StartupMessage{
		ProtocolVersion: wire.ProtocolVersion3,
		Parameters:      params,
	}); err != nil {
		return c.handleIOError(ctx, guard.hasDL, err)
	}

	var (
		authOK        bool
		scramStarted  bool
		scramVerified bool
		scramClient   *auth.SCRAMClient
	)

	for {
		msg, err := c.reader.ReadBackend()
		if err != nil {
			return c.handleIOError(ctx, guard.hasDL, err)
		}

		switch m := msg.(type) {
		case *wire.AuthenticationOk:
			authOK = true

		case *wire.AuthenticationCleartextPassword:
			if err := c.writer.WriteFrontend(&wire.PasswordMessage{
				Password: c.cfg.Password,
			}); err != nil {
				return c.handleIOError(ctx, guard.hasDL, err)
			}

		case *wire.AuthenticationMD5Password:
			hashed := auth.MD5Password(c.cfg.User, c.cfg.Password, m.Salt)
			if err := c.writer.WriteFrontend(&wire.PasswordMessage{
				Password: hashed,
			}); err != nil {
				return c.handleIOError(ctx, guard.hasDL, err)
			}

		case *wire.AuthenticationSASL:
			if !slices.Contains(m.Mechanisms, auth.MechanismSCRAMSHA256) {
				return fmt.Errorf("pgwire: server offered unsupported SASL mechanisms %v", m.Mechanisms)
			}
			scramStarted = true
			scramClient, err = auth.NewSCRAMClient(c.cfg.User, c.cfg.Password)
			if err != nil {
				return err
			}
			clientFirst, err := scramClient.ClientFirst()
			if err != nil {
				return err
			}
			if err := c.writer.WriteFrontend(&wire.SASLInitialResponse{
				Mechanism: auth.MechanismSCRAMSHA256,
				Data:      []byte(clientFirst),
			}); err != nil {
				return c.handleIOError(ctx, guard.hasDL, err)
			}

		case *wire.AuthenticationSASLContinue:
			if scramClient == nil {
				return errors.New("pgwire: unexpected AuthenticationSASLContinue")
			}
			clientFinal, err := scramClient.Step(string(m.Data))
			if err != nil {
				return err
			}
			if err := c.writer.WriteFrontend(&wire.SASLResponse{
				Data: []byte(clientFinal),
			}); err != nil {
				return c.handleIOError(ctx, guard.hasDL, err)
			}

		case *wire.AuthenticationSASLFinal:
			if scramClient == nil {
				return errors.New("pgwire: unexpected AuthenticationSASLFinal")
			}
			if err := scramClient.VerifyServerFinal(string(m.Data)); err != nil {
				return err
			}
			scramVerified = true

		case *wire.AuthenticationKerberosV5,
			*wire.AuthenticationSCMCredential,
			*wire.AuthenticationGSS,
			*wire.AuthenticationGSSContinue,
			*wire.AuthenticationSSPI:
			return fmt.Errorf("pgwire: unsupported authentication method %T", m)

		case *wire.ParameterStatus:
			c.setParam(m.Name, m.Value)

		case *wire.BackendKeyData:
			c.pid = m.PID
			c.secretKey = m.SecretKey

		case *wire.NoticeResponse, *wire.NotificationResponse:
			// Asynchronous diagnostic messages during startup are non-fatal.

		case *wire.PGError:
			return m

		case *wire.ReadyForQuery:
			if scramStarted && !scramVerified {
				return errors.New("pgwire: server skipped SCRAM final verification")
			}
			if !authOK && !scramVerified {
				return errors.New("pgwire: server reached ReadyForQuery before authentication completed")
			}
			c.txStatus.Store(int32(m.TxStatus))
			return nil

		default:
			return fmt.Errorf("pgwire: unexpected startup message %T", msg)
		}
	}
}

func (c *conn) setParam(name, value string) {
	c.paramsMu.Lock()
	c.params[name] = value
	c.paramsMu.Unlock()
}

func (c *conn) markBad() {
	c.bad.Store(true)
	if c.netConn != nil {
		_ = c.netConn.Close()
	}
}

func (c *conn) isBroken() bool {
	return c.closed.Load() || c.bad.Load()
}

func (c *conn) handleIOError(ctx context.Context, hasDL bool, err error) error {
	c.markBad()
	if mapped, ok := mapContextErr(ctx, hasDL, err); ok {
		return mapped
	}
	return wrapUnexpectedEOF(err)
}

func mapContextErr(ctx context.Context, hasDL bool, err error) (error, bool) {
	if ctx != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr, true
		}
	}
	if hasDL && errors.Is(err, os.ErrDeadlineExceeded) {
		return context.DeadlineExceeded, true
	}
	return err, false
}

func wrapUnexpectedEOF(err error) error {
	if errors.Is(err, io.EOF) {
		return io.ErrUnexpectedEOF
	}
	return err
}

func isFatalPGError(e *wire.PGError) bool {
	if e == nil {
		return false
	}
	return strings.EqualFold(e.Severity, "FATAL") ||
		strings.EqualFold(e.SeverityUnlocalized, "FATAL") ||
		strings.EqualFold(e.Severity, "PANIC") ||
		strings.EqualFold(e.SeverityUnlocalized, "PANIC")
}

func (c *conn) CheckNamedValue(nv *driver.NamedValue) error {
	return checkNamedValue(nv)
}

func (c *conn) IsValid() bool {
	if c.isBroken() || c.inQuery.Load() {
		return false
	}
	status := byte(c.txStatus.Load())
	return status == 0 || status == wire.TxIdle
}

func (c *conn) ResetSession(ctx context.Context) error {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	if !c.IsValid() {
		return driver.ErrBadConn
	}
	return nil
}

func (c *conn) Ping(ctx context.Context) error {
	if c.isBroken() {
		return driver.ErrBadConn
	}
	if c.inQuery.Load() {
		return errors.New("pgwire: connection busy")
	}
	if _, err := c.execSimple(ctx, "SELECT 1"); err != nil {
		var pgErr *wire.PGError
		if errors.As(err, &pgErr) {
			return pgErr
		}
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return err
		}
		return driver.ErrBadConn
	}
	return nil
}

func (c *conn) Close() error {
	if !c.closed.CompareAndSwap(false, true) {
		return nil
	}
	if !c.bad.Load() && !c.inQuery.Load() && c.netConn != nil {
		_ = c.netConn.SetWriteDeadline(time.Now().Add(terminateWriteTimeout))
		_ = c.writer.WriteFrontend(&wire.Terminate{})
	}
	if c.netConn != nil {
		return c.netConn.Close()
	}
	return nil
}

func (c *conn) Prepare(query string) (driver.Stmt, error) {
	return c.PrepareContext(context.Background(), query)
}

func (c *conn) PrepareContext(ctx context.Context, query string) (driver.Stmt, error) {
	if c.isBroken() {
		return nil, driver.ErrBadConn
	}
	if c.inQuery.Load() {
		return nil, errors.New("pgwire: connection busy with open rows")
	}

	stmtName := fmt.Sprintf("pgwire_stmt_%d", c.nextStmtID.Add(1))
	out, err := c.roundTripUntilReady(ctx,
		&wire.Parse{Name: stmtName, Query: query},
		&wire.Describe{ObjectType: wire.ObjectStatement, Name: stmtName},
		&wire.Sync{},
	)
	if err != nil {
		return nil, err
	}
	if out.pgErr != nil {
		return nil, out.pgErr
	}

	return &pgStmt{
		conn:      c,
		name:      stmtName,
		query:     query,
		paramOIDs: out.paramOIDs,
		hasParams: out.hasParamDesc,
		fields:    out.fields,
		noData:    out.noData,
	}, nil
}

func (c *conn) Begin() (driver.Tx, error) {
	return c.BeginTx(context.Background(), driver.TxOptions{})
}

func (c *conn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	if c.isBroken() {
		return nil, driver.ErrBadConn
	}
	if c.inQuery.Load() {
		return nil, errors.New("pgwire: connection busy with open rows")
	}

	beginSQL, err := buildBeginSQL(opts)
	if err != nil {
		return nil, err
	}
	if _, err := c.execSimple(ctx, beginSQL); err != nil {
		return nil, err
	}
	return &pgTx{conn: c}, nil
}

func buildBeginSQL(opts driver.TxOptions) (string, error) {
	var b strings.Builder
	b.WriteString("BEGIN")

	switch sql.IsolationLevel(opts.Isolation) {
	case sql.LevelDefault:
	case sql.LevelReadUncommitted:
		b.WriteString(" ISOLATION LEVEL READ UNCOMMITTED")
	case sql.LevelReadCommitted:
		b.WriteString(" ISOLATION LEVEL READ COMMITTED")
	case sql.LevelRepeatableRead, sql.LevelSnapshot:
		b.WriteString(" ISOLATION LEVEL REPEATABLE READ")
	case sql.LevelSerializable, sql.LevelLinearizable:
		b.WriteString(" ISOLATION LEVEL SERIALIZABLE")
	default:
		return "", fmt.Errorf("pgwire: unsupported isolation level %d", opts.Isolation)
	}

	if opts.ReadOnly {
		b.WriteString(" READ ONLY")
	}
	return b.String(), nil
}

func (c *conn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	if c.isBroken() {
		return nil, driver.ErrBadConn
	}
	if c.inQuery.Load() {
		return nil, errors.New("pgwire: connection busy with open rows")
	}

	if len(args) == 0 {
		return c.execSimple(ctx, query)
	}
	return c.execExtended(ctx, "", query, nil, args)
}

func (c *conn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	if c.isBroken() {
		return nil, driver.ErrBadConn
	}
	if c.inQuery.Load() {
		return nil, errors.New("pgwire: connection busy with open rows")
	}

	if len(args) == 0 {
		return c.querySimple(ctx, query)
	}
	return c.queryExtendedOneShot(ctx, query, args)
}

func (c *conn) execSimple(ctx context.Context, query string) (driver.Result, error) {
	out, err := c.roundTripUntilReady(ctx, &wire.Query{Query: query})
	if err != nil {
		return nil, err
	}
	if out.pgErr != nil {
		return nil, out.pgErr
	}
	return &pgResult{
		rowsAffected:    out.rowsAffected,
		hasRowsAffected: out.hasRowsAffected,
	}, nil
}

func (c *conn) execExtended(ctx context.Context, stmtName, query string, expectedOIDs []uint32, args []driver.NamedValue) (driver.Result, error) {
	paramOIDs, rawParams, err := encodeParameters(args, expectedOIDs)
	if err != nil {
		return nil, err
	}

	var msgs []wire.FrontendMessage
	if stmtName == "" {
		msgs = []wire.FrontendMessage{
			&wire.Parse{Name: "", Query: query, ParameterOIDs: paramOIDs},
			&wire.Bind{
				DestinationPortal: "",
				PreparedStatement: "",
				Parameters:        rawParams,
			},
			&wire.Execute{Portal: "", MaxRows: 0},
			&wire.Sync{},
		}
	} else {
		msgs = []wire.FrontendMessage{
			&wire.Bind{
				DestinationPortal: "",
				PreparedStatement: stmtName,
				Parameters:        rawParams,
			},
			&wire.Execute{Portal: "", MaxRows: 0},
			&wire.Sync{},
		}
	}

	out, err := c.roundTripUntilReady(ctx, msgs...)
	if err != nil {
		return nil, err
	}
	if out.pgErr != nil {
		return nil, out.pgErr
	}
	return &pgResult{
		rowsAffected:    out.rowsAffected,
		hasRowsAffected: out.hasRowsAffected,
	}, nil
}

type readyOutcome struct {
	rowsAffected    int64
	hasRowsAffected bool
	paramOIDs       []uint32
	hasParamDesc    bool
	fields          []wire.FieldDescription
	noData          bool
	pgErr           *wire.PGError
}

func (c *conn) roundTripUntilReady(ctx context.Context, msgs ...wire.FrontendMessage) (out readyOutcome, retErr error) {
	guard, err := c.beginCtxIO(ctx)
	if err != nil {
		return out, err
	}
	defer func() {
		if endErr := guard.end(); endErr != nil && retErr == nil {
			retErr = endErr
		}
	}()

	if err := c.writer.WriteFrontend(msgs...); err != nil {
		return out, c.handleIOError(ctx, guard.hasDL, err)
	}

	return c.readUntilReady(ctx, guard.hasDL, out)
}

func (c *conn) readUntilReady(ctx context.Context, hasDL bool, out readyOutcome) (readyOutcome, error) {
	for {
		msg, err := c.reader.ReadBackend()
		if err != nil {
			c.markBad()
			if mapped, ok := mapContextErr(ctx, hasDL, err); ok {
				return out, mapped
			}
			if out.pgErr != nil {
				return out, out.pgErr
			}
			return out, wrapUnexpectedEOF(err)
		}

		switch m := msg.(type) {
		case *wire.ParseComplete,
			*wire.BindComplete,
			*wire.CloseComplete,
			*wire.DataRow,
			*wire.EmptyQueryResponse,
			*wire.PortalSuspended,
			*wire.NoticeResponse,
			*wire.NotificationResponse:

		case *wire.ParameterStatus:
			c.setParam(m.Name, m.Value)

		case *wire.ParameterDescription:
			out.paramOIDs = m.ParameterOIDs
			out.hasParamDesc = true

		case *wire.RowDescription:
			out.fields = m.Fields

		case *wire.NoData:
			out.noData = true

		case *wire.CommandComplete:
			if n, ok := parseCommandTag(m.CommandTag); ok {
				out.rowsAffected = n
				out.hasRowsAffected = true
			}

		case *wire.PGError:
			if out.pgErr == nil {
				out.pgErr = m
			}

		case *wire.ReadyForQuery:
			c.txStatus.Store(int32(m.TxStatus))
			return out, nil

		default:
			c.markBad()
			return out, fmt.Errorf("pgwire: unexpected wire message %T", msg)
		}
	}
}

func (c *conn) querySimple(ctx context.Context, query string) (driver.Rows, error) {
	return c.startRows(ctx, nil, true, &wire.Query{Query: query})
}

func (c *conn) queryExtendedOneShot(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	paramOIDs, rawParams, err := encodeParameters(args, nil)
	if err != nil {
		return nil, err
	}
	return c.startRows(ctx, nil, false,
		&wire.Parse{Name: "", Query: query, ParameterOIDs: paramOIDs},
		&wire.Bind{
			DestinationPortal: "",
			PreparedStatement: "",
			Parameters:        rawParams,
		},
		&wire.Describe{ObjectType: wire.ObjectPortal, Name: ""},
		&wire.Execute{Portal: "", MaxRows: 0},
		&wire.Sync{},
	)
}

func (c *conn) startRows(ctx context.Context, initialFields []wire.FieldDescription, simple bool, msgs ...wire.FrontendMessage) (driver.Rows, error) {
	guard, err := c.beginCtxIO(ctx)
	if err != nil {
		return nil, err
	}

	c.inQuery.Store(true)
	if err := c.writer.WriteFrontend(msgs...); err != nil {
		c.inQuery.Store(false)
		mapped := c.handleIOError(ctx, guard.hasDL, err)
		guard.end()
		return nil, mapped
	}

	var firstErr *wire.PGError
	for {
		msg, err := c.reader.ReadBackend()
		if err != nil {
			c.inQuery.Store(false)
			c.markBad()
			guard.end()
			if mapped, ok := mapContextErr(ctx, guard.hasDL, err); ok {
				return nil, mapped
			}
			if firstErr != nil {
				return nil, firstErr
			}
			return nil, wrapUnexpectedEOF(err)
		}

		switch m := msg.(type) {
		case *wire.ParseComplete,
			*wire.BindComplete,
			*wire.NoticeResponse,
			*wire.NotificationResponse:

		case *wire.ParameterStatus:
			c.setParam(m.Name, m.Value)

		case *wire.RowDescription:
			return &pgRows{
				conn:   c,
				fields: m.Fields,
				ctx:    ctx,
				guard:  guard,
				simple: simple,
			}, nil

		case *wire.DataRow:
			return &pgRows{
				conn:       c,
				fields:     initialFields,
				pendingRow: m,
				ctx:        ctx,
				guard:      guard,
				simple:     simple,
			}, nil

		case *wire.NoData, *wire.CommandComplete, *wire.EmptyQueryResponse:
			// Continue reading until either a subsequent RowDescription (for
			// multi-statement simple queries) or ReadyForQuery arrives.

		case *wire.PGError:
			if firstErr == nil {
				firstErr = m
			}

		case *wire.ReadyForQuery:
			c.txStatus.Store(int32(m.TxStatus))
			c.inQuery.Store(false)
			if endErr := guard.end(); endErr != nil && firstErr == nil {
				return nil, endErr
			}
			if firstErr != nil {
				return nil, firstErr
			}
			return &pgRows{
				conn:    c,
				fields:  initialFields,
				drained: true,
			}, nil

		default:
			c.inQuery.Store(false)
			guard.end()
			c.markBad()
			return nil, fmt.Errorf("pgwire: unexpected message %T starting query", msg)
		}
	}
}

// pgTx implements database/sql/driver.Tx.
type pgTx struct {
	conn *conn
	done atomic.Bool
}

func (tx *pgTx) Commit() error {
	return tx.finish("COMMIT")
}

func (tx *pgTx) Rollback() error {
	return tx.finish("ROLLBACK")
}

func (tx *pgTx) finish(stmt string) error {
	if !tx.done.CompareAndSwap(false, true) {
		return nil
	}
	if tx.conn.isBroken() {
		return driver.ErrBadConn
	}
	if tx.conn.inQuery.Load() {
		tx.conn.markBad()
		return driver.ErrBadConn
	}
	_, err := tx.conn.execSimple(context.Background(), stmt)
	return err
}

// pgResult implements database/sql/driver.Result.
type pgResult struct {
	rowsAffected    int64
	hasRowsAffected bool
}

func (r *pgResult) LastInsertId() (int64, error) {
	return 0, ErrLastInsertIdUnsupported
}

func (r *pgResult) RowsAffected() (int64, error) {
	if !r.hasRowsAffected {
		return 0, nil
	}
	return r.rowsAffected, nil
}

// pgStmt implements database/sql/driver.Stmt, StmtExecContext, StmtQueryContext, and NamedValueChecker.
type pgStmt struct {
	conn      *conn
	name      string
	query     string
	paramOIDs []uint32
	hasParams bool
	fields    []wire.FieldDescription
	noData    bool
	closed    atomic.Bool
}

func (s *pgStmt) CheckNamedValue(nv *driver.NamedValue) error {
	return checkNamedValue(nv)
}

func (s *pgStmt) NumInput() int {
	if !s.hasParams {
		return -1
	}
	return len(s.paramOIDs)
}

func (s *pgStmt) Close() error {
	if !s.closed.CompareAndSwap(false, true) {
		return nil
	}
	if s.conn.isBroken() || s.conn.inQuery.Load() {
		return nil
	}
	out, err := s.conn.roundTripUntilReady(context.Background(),
		&wire.Close{ObjectType: wire.ObjectStatement, Name: s.name},
		&wire.Sync{},
	)
	if err != nil {
		// Statement Close during teardown on a dropped socket should not error.
		return nil
	}
	if out.pgErr != nil {
		return out.pgErr
	}
	return nil
}

func (s *pgStmt) Exec(args []driver.Value) (driver.Result, error) {
	return s.ExecContext(context.Background(), valuesToNamed(args))
}

func (s *pgStmt) ExecContext(ctx context.Context, args []driver.NamedValue) (driver.Result, error) {
	if s.closed.Load() {
		return nil, errors.New("pgwire: statement is closed")
	}
	if s.conn.isBroken() {
		return nil, driver.ErrBadConn
	}
	if s.conn.inQuery.Load() {
		return nil, errors.New("pgwire: connection busy with open rows")
	}
	return s.conn.execExtended(ctx, s.name, s.query, s.paramOIDs, args)
}

func (s *pgStmt) Query(args []driver.Value) (driver.Rows, error) {
	return s.QueryContext(context.Background(), valuesToNamed(args))
}

func (s *pgStmt) QueryContext(ctx context.Context, args []driver.NamedValue) (driver.Rows, error) {
	if s.closed.Load() {
		return nil, errors.New("pgwire: statement is closed")
	}
	if s.conn.isBroken() {
		return nil, driver.ErrBadConn
	}
	if s.conn.inQuery.Load() {
		return nil, errors.New("pgwire: connection busy with open rows")
	}
	_, rawParams, err := encodeParameters(args, s.paramOIDs)
	if err != nil {
		return nil, err
	}
	return s.conn.startRows(ctx, s.fields, false,
		&wire.Bind{
			DestinationPortal: "",
			PreparedStatement: s.name,
			Parameters:        rawParams,
		},
		&wire.Execute{Portal: "", MaxRows: 0},
		&wire.Sync{},
	)
}

func valuesToNamed(args []driver.Value) []driver.NamedValue {
	if len(args) == 0 {
		return nil
	}
	out := make([]driver.NamedValue, len(args))
	for i, v := range args {
		out[i] = driver.NamedValue{Ordinal: i + 1, Value: v}
	}
	return out
}
