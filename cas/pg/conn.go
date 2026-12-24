package pg

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"time"

	"github.com/WillBeebe/pgwire/auth"
	"github.com/WillBeebe/pgwire/cas"
	"github.com/WillBeebe/pgwire/cas/internal/faricas"
	"github.com/WillBeebe/pgwire/oids"
	"github.com/WillBeebe/pgwire/wire"
)

const (
	defaultTableName = "cas_entries"
	defaultMaxConns  = 8
	closeWriteGrace  = 250 * time.Millisecond
)

// Config configures a single-RTT PostgreSQL CAS Store connection pool.
type Config struct {
	// Addr is the TCP host:port address of the PostgreSQL server (e.g. "127.0.0.1:5432").
	// Required unless DialContext is provided.
	Addr string

	// User is the PostgreSQL role name sent in StartupMessage.
	// Defaults to "postgres" when empty and not present in StartupParams.
	User string

	// Password is the password used for SCRAM-SHA-256, MD5, or cleartext auth.
	Password string

	// Database is the PostgreSQL database name sent in StartupMessage.
	Database string

	// Table is the CAS table name (optionally schema-qualified, e.g. "public.cas_entries").
	// Defaults to "cas_entries".
	Table string

	// SSLMode controls TLS negotiation via auth.NegotiateTLS.
	// Empty defaults to auth.SSLPrefer.
	SSLMode auth.SSLMode

	// TLSConfig configures TLS verification and client certificates when TLS is negotiated.
	TLSConfig *tls.Config

	// MaxConns sets the maximum number of concurrent PostgreSQL connections in the pool.
	// Values <= 0 default to 8.
	MaxConns int

	// MaxFrameSize bounds the maximum PostgreSQL wire frame size in bytes.
	// Values <= 0 default to wire.DefaultMaxFrameSize.
	MaxFrameSize int

	// DialContext optionally overrides network dialing.
	DialContext func(ctx context.Context, addr string) (net.Conn, error)

	// StartupParams supplies additional parameters for the PostgreSQL StartupMessage.
	StartupParams map[string]string
}

type pgConn struct {
	netConn net.Conn
	rd      *wire.Reader
	wr      *wire.Writer
	pid     int32
	secret  int32
	params  map[string]string
}

type extendedResult struct {
	rows       [][][]byte
	colFormats []oids.Format
	commandTag string
}

type connPool struct {
	cfg Config

	mu        sync.Mutex
	closed    bool
	openConns int
	idle      []*pgConn
	notifyCh  chan struct{}
	closedCh  chan struct{}
}

func newConnPool(cfg Config) (*connPool, error) {
	v, err := faricas.TryPgValidatePoolConfig(
		cfg.Addr != "",
		cfg.DialContext != nil,
		int64(cfg.MaxConns),
		int64(cfg.MaxFrameSize),
		int64(wire.DefaultMaxFrameSize),
		string(cfg.SSLMode),
	)
	if err != nil {
		return nil, fmt.Errorf("%w: %q", auth.ErrInvalidSSLMode, cfg.SSLMode)
	}
	if !v.Ok {
		if v.ErrCode == 3 {
			return nil, fmt.Errorf("%w: %q", auth.ErrInvalidSSLMode, cfg.SSLMode)
		}
		return nil, errors.New(v.ErrMsg)
	}
	cfg.MaxConns = int(v.MaxConns)
	cfg.MaxFrameSize = int(v.MaxFrameSize)
	cfg.SSLMode = auth.SSLMode(v.SslMode)
	if cfg.StartupParams != nil {
		cp := make(map[string]string, len(cfg.StartupParams))
		for k, v := range cfg.StartupParams {
			cp[k] = v
		}
		cfg.StartupParams = cp
	}
	if cfg.TLSConfig != nil {
		cfg.TLSConfig = cfg.TLSConfig.Clone()
	}

	return &connPool{
		cfg:      cfg,
		notifyCh: make(chan struct{}),
		closedCh: make(chan struct{}),
	}, nil
}

func (p *connPool) isClosed() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.closed
}

func (p *connPool) close() error {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil
	}
	p.closed = true
	idle := p.idle
	p.idle = nil
	close(p.closedCh)
	close(p.notifyCh)
	p.mu.Unlock()

	var firstErr error
	for _, c := range idle {
		if err := terminateAndCloseConn(c); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func (p *connPool) acquire(ctx context.Context) (*pgConn, error) {
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		p.mu.Lock()
		if p.closed {
			p.mu.Unlock()
			return nil, cas.ErrClosed
		}
		if n := len(p.idle); n > 0 {
			c := p.idle[n-1]
			p.idle[n-1] = nil
			p.idle = p.idle[:n-1]
			p.mu.Unlock()
			return c, nil
		}
		if p.openConns < p.cfg.MaxConns {
			p.openConns++
			p.mu.Unlock()

			c, err := p.dialAndHandshake(ctx)
			if err != nil {
				p.mu.Lock()
				p.openConns--
				p.signalWaitersLocked()
				p.mu.Unlock()
				return nil, err
			}
			p.mu.Lock()
			closed := p.closed
			if closed {
				p.openConns--
			}
			p.mu.Unlock()
			if closed {
				_ = terminateAndCloseConn(c)
				return nil, cas.ErrClosed
			}
			return c, nil
		}
		waitCh := p.notifyCh
		closedCh := p.closedCh
		p.mu.Unlock()

		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-closedCh:
			return nil, cas.ErrClosed
		case <-waitCh:
		}
	}
}

func (p *connPool) release(c *pgConn, poison bool) {
	if c == nil {
		return
	}
	if poison {
		_ = c.netConn.Close()
		p.mu.Lock()
		p.openConns--
		p.signalWaitersLocked()
		p.mu.Unlock()
		return
	}

	p.mu.Lock()
	if p.closed {
		p.openConns--
		p.mu.Unlock()
		_ = terminateAndCloseConn(c)
		return
	}
	p.idle = append(p.idle, c)
	p.signalWaitersLocked()
	p.mu.Unlock()
}

func (p *connPool) signalWaitersLocked() {
	if p.closed {
		return
	}
	close(p.notifyCh)
	p.notifyCh = make(chan struct{})
}

func terminateAndCloseConn(c *pgConn) error {
	if c == nil {
		return nil
	}
	_ = c.netConn.SetWriteDeadline(time.Now().Add(closeWriteGrace))
	_ = c.wr.WriteFrontend(&wire.Terminate{})
	return c.netConn.Close()
}

func (p *connPool) dialAndHandshake(ctx context.Context) (*pgConn, error) {
	_, hasDL := ctx.Deadline()

	var rawConn net.Conn
	var err error
	if p.cfg.DialContext != nil {
		rawConn, err = p.cfg.DialContext(ctx, p.cfg.Addr)
	} else {
		var d net.Dialer
		rawConn, err = d.DialContext(ctx, "tcp", p.cfg.Addr)
	}
	if err != nil {
		if ctxErr, ok := mapContextErr(ctx, hasDL, err); ok {
			return nil, ctxErr
		}
		return nil, fmt.Errorf("pg: dial %q: %w", p.cfg.Addr, err)
	}

	conn, err := auth.NegotiateTLS(ctx, rawConn, p.cfg.SSLMode, p.cfg.TLSConfig)
	if err != nil {
		_ = rawConn.Close()
		if ctxErr, ok := mapContextErr(ctx, hasDL, err); ok {
			return nil, ctxErr
		}
		return nil, err
	}

	rd, err := wire.NewReaderWithLimit(conn, p.cfg.MaxFrameSize)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	wr, err := wire.NewWriterWithLimit(conn, p.cfg.MaxFrameSize)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}

	c := &pgConn{
		netConn: conn,
		rd:      rd,
		wr:      wr,
		params:  make(map[string]string),
	}

	if err := p.handshake(ctx, c); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return c, nil
}

func (p *connPool) handshake(ctx context.Context, c *pgConn) (retErr error) {
	if err := ctx.Err(); err != nil {
		return err
	}
	dl, hasDL := ctx.Deadline()
	if hasDL {
		if err := c.netConn.SetDeadline(dl); err != nil {
			if ctxErr, ok := mapContextErr(ctx, hasDL, err); ok {
				return ctxErr
			}
			return err
		}
	}
	stopCancel := context.AfterFunc(ctx, func() {
		_ = c.netConn.SetDeadline(time.Now())
	})
	defer func() {
		stopped := stopCancel()
		if !stopped || ctx.Err() != nil {
			if retErr == nil {
				if err := ctx.Err(); err != nil {
					retErr = err
				} else {
					retErr = context.Canceled
				}
			}
			return
		}
		if hasDL && retErr == nil {
			if err := c.netConn.SetDeadline(time.Time{}); err != nil {
				retErr = err
			}
		}
	}()

	params := make(map[string]string, len(p.cfg.StartupParams)+3)
	for k, v := range p.cfg.StartupParams {
		params[k] = v
	}
	if _, ok := params["client_encoding"]; !ok {
		params["client_encoding"] = "UTF8"
	}
	if p.cfg.Database != "" {
		params["database"] = p.cfg.Database
	}
	user := p.cfg.User
	if user == "" {
		if existing, ok := params["user"]; ok && existing != "" {
			user = existing
		} else {
			user = "postgres"
		}
	}
	params["user"] = user

	startup := &wire.StartupMessage{
		ProtocolVersion: wire.ProtocolVersion3,
		Parameters:      params,
	}
	if err := c.wr.WriteFrontend(startup); err != nil {
		if ctxErr, ok := mapContextErr(ctx, hasDL, err); ok {
			return ctxErr
		}
		return fmt.Errorf("pg: send StartupMessage: %w", err)
	}

	var scramClient *auth.SCRAMClient
	var scramStarted bool
	var scramVerified bool
	var authOK bool

	for {
		msg, err := c.rd.ReadBackend()
		if err != nil {
			if ctxErr, ok := mapContextErr(ctx, hasDL, err); ok {
				return ctxErr
			}
			return fmt.Errorf("pg: startup read: %w", err)
		}

		switch m := msg.(type) {
		case *wire.AuthenticationOk:
			if scramStarted && !scramVerified {
				return errors.New("pg: server sent AuthenticationOk without SASL final verification")
			}
			authOK = true

		case *wire.AuthenticationCleartextPassword:
			if err := c.wr.WriteFrontend(&wire.PasswordMessage{Password: p.cfg.Password}); err != nil {
				if ctxErr, ok := mapContextErr(ctx, hasDL, err); ok {
					return ctxErr
				}
				return fmt.Errorf("pg: send cleartext password: %w", err)
			}

		case *wire.AuthenticationMD5Password:
			pw := auth.MD5Password(user, p.cfg.Password, m.Salt)
			if err := c.wr.WriteFrontend(&wire.PasswordMessage{Password: pw}); err != nil {
				if ctxErr, ok := mapContextErr(ctx, hasDL, err); ok {
					return ctxErr
				}
				return fmt.Errorf("pg: send MD5 password: %w", err)
			}

		case *wire.AuthenticationSASL:
			if !supportsMechanism(m.Mechanisms, auth.MechanismSCRAMSHA256) {
				return fmt.Errorf("%w: server SASL mechanisms %v do not include %s",
					wire.ErrUnsupportedAuth, m.Mechanisms, auth.MechanismSCRAMSHA256)
			}
			scramClient, err = auth.NewSCRAMClient(user, p.cfg.Password)
			if err != nil {
				return fmt.Errorf("pg: init SCRAM-SHA-256: %w", err)
			}
			clientFirst, err := scramClient.ClientFirst()
			if err != nil {
				return fmt.Errorf("pg: SCRAM client-first: %w", err)
			}
			scramStarted = true
			if err := c.wr.WriteFrontend(&wire.SASLInitialResponse{
				Mechanism: auth.MechanismSCRAMSHA256,
				Data:      []byte(clientFirst),
			}); err != nil {
				if ctxErr, ok := mapContextErr(ctx, hasDL, err); ok {
					return ctxErr
				}
				return fmt.Errorf("pg: send SASLInitialResponse: %w", err)
			}

		case *wire.AuthenticationSASLContinue:
			if scramClient == nil {
				return errors.New("pg: unexpected AuthenticationSASLContinue")
			}
			clientFinal, err := scramClient.Step(string(m.Data))
			if err != nil {
				return fmt.Errorf("pg: SCRAM step: %w", err)
			}
			if err := c.wr.WriteFrontend(&wire.SASLResponse{Data: []byte(clientFinal)}); err != nil {
				if ctxErr, ok := mapContextErr(ctx, hasDL, err); ok {
					return ctxErr
				}
				return fmt.Errorf("pg: send SASLResponse: %w", err)
			}

		case *wire.AuthenticationSASLFinal:
			if scramClient == nil {
				return errors.New("pg: unexpected AuthenticationSASLFinal")
			}
			if err := scramClient.VerifyServerFinal(string(m.Data)); err != nil {
				return fmt.Errorf("pg: SCRAM server verification failed: %w", err)
			}
			scramVerified = true

		case *wire.AuthenticationKerberosV5,
			*wire.AuthenticationSCMCredential,
			*wire.AuthenticationGSS,
			*wire.AuthenticationGSSContinue,
			*wire.AuthenticationSSPI:
			return fmt.Errorf("%w: unsupported authentication message %T", wire.ErrUnsupportedAuth, m)

		case *wire.ParameterStatus:
			c.params[m.Name] = m.Value

		case *wire.BackendKeyData:
			c.pid = m.PID
			c.secret = m.SecretKey

		case *wire.NoticeResponse:
			// Asynchronous server notices during startup are non-fatal.

		case *wire.PGError:
			return m

		case *wire.ReadyForQuery:
			switch faricas.PgCheckHandshakeReady(authOK, m.TxStatus) {
			case 1:
				return errors.New("pg: server sent ReadyForQuery before AuthenticationOk")
			case 2:
				return fmt.Errorf("pg: unexpected initial transaction status %q", m.TxStatus)
			default:
				return nil
			}

		default:
			return fmt.Errorf("pg: unexpected startup message %T", msg)
		}
	}
}

func (p *connPool) execSingleRTT(
	ctx context.Context,
	query string,
	paramOIDs []uint32,
	params [][]byte,
	paramFormats []int16,
	resultFormats []int16,
) (extendedResult, error) {
	c, err := p.acquire(ctx)
	if err != nil {
		return extendedResult{}, err
	}
	if err := ctx.Err(); err != nil {
		p.release(c, false)
		return extendedResult{}, err
	}

	dl, hasDL := ctx.Deadline()
	if hasDL {
		if err := c.netConn.SetDeadline(dl); err != nil {
			p.release(c, true)
			if ctxErr, ok := mapContextErr(ctx, hasDL, err); ok {
				return extendedResult{}, ctxErr
			}
			return extendedResult{}, err
		}
	}
	stopCancel := context.AfterFunc(ctx, func() {
		_ = c.netConn.SetDeadline(time.Now())
	})

	parseMsg := &wire.Parse{
		Name:          "",
		Query:         query,
		ParameterOIDs: paramOIDs,
	}
	bindMsg := &wire.Bind{
		DestinationPortal:    "",
		PreparedStatement:    "",
		ParameterFormatCodes: paramFormats,
		Parameters:           params,
		ResultFormatCodes:    resultFormats,
	}
	execMsg := &wire.Execute{
		Portal:  "",
		MaxRows: 0,
	}
	syncMsg := &wire.Sync{}

	// Flush Parse + Bind + Execute + Sync in a single contiguous TCP write (1 RTT).
	writeErr := c.wr.WriteFrontend(parseMsg, bindMsg, execMsg, syncMsg)
	if writeErr != nil {
		_ = stopCancel()
		p.release(c, true)
		if ctxErr, ok := mapContextErr(ctx, hasDL, writeErr); ok {
			return extendedResult{}, ctxErr
		}
		return extendedResult{}, fmt.Errorf("pg: write pipeline: %w", writeErr)
	}

	var res extendedResult
	var pgErr *wire.PGError
	var readErr error
	poisoned := false

	for {
		msg, err := c.rd.ReadBackend()
		if err != nil {
			readErr = err
			poisoned = true
			break
		}

		switch m := msg.(type) {
		case *wire.ParseComplete, *wire.BindComplete, *wire.NoData, *wire.ParameterDescription, *wire.EmptyQueryResponse:
			// Expected protocol lifecycle acknowledgments.

		case *wire.RowDescription:
			res.colFormats = make([]oids.Format, len(m.Fields))
			for i, f := range m.Fields {
				res.colFormats[i] = oids.Format(f.Format)
			}

		case *wire.DataRow:
			res.rows = append(res.rows, m.Values)

		case *wire.CommandComplete:
			res.commandTag = m.CommandTag

		case *wire.PGError:
			if pgErr == nil {
				pgErr = m
			}
			if isFatalPGError(m) {
				poisoned = true
				goto done
			}

		case *wire.NoticeResponse, *wire.NotificationResponse:
			// Non-fatal asynchronous messages.

		case *wire.ParameterStatus:
			c.params[m.Name] = m.Value

		case *wire.ReadyForQuery:
			if m.TxStatus != wire.TxIdle {
				poisoned = true
			}
			goto done

		default:
			readErr = fmt.Errorf("pg: unexpected backend message %T during extended query", msg)
			poisoned = true
			goto done
		}
	}

done:
	if !stopCancel() {
		poisoned = true
	} else if hasDL && !poisoned {
		if err := c.netConn.SetDeadline(time.Time{}); err != nil {
			poisoned = true
		}
	}
	if ctx.Err() != nil {
		poisoned = true
	}

	p.release(c, poisoned)

	if pgErr != nil {
		return extendedResult{}, pgErr
	}
	if readErr != nil {
		if ctxErr, ok := mapContextErr(ctx, hasDL, readErr); ok {
			return extendedResult{}, ctxErr
		}
		if errors.Is(readErr, io.EOF) {
			return extendedResult{}, fmt.Errorf("pg: unexpected EOF: %w", readErr)
		}
		return extendedResult{}, readErr
	}
	return res, nil
}

func mapContextErr(ctx context.Context, hasDL bool, err error) (error, bool) {
	if ctxErr := ctx.Err(); ctxErr != nil {
		return ctxErr, true
	}
	if hasDL && errors.Is(err, os.ErrDeadlineExceeded) {
		return context.DeadlineExceeded, true
	}
	return err, false
}

func isFatalPGError(e *wire.PGError) bool {
	if e == nil {
		return false
	}
	fatal, err := faricas.TryPgIsFatalSeverity([]byte(e.Severity), []byte(e.SeverityUnlocalized))
	return err == nil && fatal
}

func supportsMechanism(mechs []string, target string) bool {
	for _, m := range mechs {
		if m == target {
			return true
		}
	}
	return false
}
