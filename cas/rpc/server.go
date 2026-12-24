package rpc

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/WillBeebe/pgwire/cas"
	"github.com/WillBeebe/pgwire/cas/internal/faricas"
)

// ServerOption configures a Server.
type ServerOption func(*serverConfig)

type serverConfig struct {
	maxFrameSize   int
	handlerTimeout time.Duration
}

// WithMaxFrameSize sets the maximum payload size in bytes accepted or sent per RPC frame.
func WithMaxFrameSize(n int) ServerOption {
	return func(cfg *serverConfig) {
		if n > 0 {
			cfg.maxFrameSize = n
		}
	}
}

// WithHandlerTimeout caps the execution timeout for server-side RPC handlers when
// no shorter client deadline is specified.
func WithHandlerTimeout(d time.Duration) ServerOption {
	return func(cfg *serverConfig) {
		if d > 0 {
			cfg.handlerTimeout = d
		}
	}
}

// Server serves framed RPC requests for a cas.Store over TCP or Unix sockets.
type Server struct {
	store          cas.Store
	maxFrameSize   int
	handlerTimeout time.Duration

	mu        sync.Mutex
	closed    bool
	draining  bool
	listeners map[net.Listener]struct{}
	firstAddr net.Addr
	conns     map[*serverConn]struct{}
	baseCtx   context.Context
	cancel    context.CancelFunc
	inFlight  sync.WaitGroup
	connWG    sync.WaitGroup
}

// NewServer constructs an RPC Server backed by store.
func NewServer(store cas.Store, opts ...ServerOption) *Server {
	cfg := serverConfig{
		maxFrameSize: defaultMaxFrameSize,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	baseCtx, cancel := context.WithCancel(context.Background())
	return &Server{
		store:          store,
		maxFrameSize:   cfg.maxFrameSize,
		handlerTimeout: cfg.handlerTimeout,
		listeners:      make(map[net.Listener]struct{}),
		conns:          make(map[*serverConn]struct{}),
		baseCtx:        baseCtx,
		cancel:         cancel,
	}
}

// Addr returns the address of the first listener passed to Serve, or nil if none.
func (s *Server) Addr() net.Addr {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.firstAddr
}

// ListenAndServe listens on network ("tcp" or "unix") at address and serves requests.
func (s *Server) ListenAndServe(network, address string) error {
	ln, err := net.Listen(network, address)
	if err != nil {
		return err
	}
	return s.Serve(ln)
}

// Serve accepts incoming connections on ln and dispatches RPC requests to the store.
// Serve always returns a non-nil error; after Shutdown or Close it returns ErrServerClosed.
func (s *Server) Serve(ln net.Listener) error {
	if s.store == nil {
		return errors.New("rpc: nil cas.Store")
	}
	if ln == nil {
		return errors.New("rpc: nil net.Listener")
	}

	s.mu.Lock()
	if s.closed || s.draining {
		s.mu.Unlock()
		return ErrServerClosed
	}
	s.listeners[ln] = struct{}{}
	if s.firstAddr == nil {
		s.firstAddr = ln.Addr()
	}
	s.mu.Unlock()

	defer func() {
		s.mu.Lock()
		delete(s.listeners, ln)
		s.mu.Unlock()
		_ = ln.Close()
	}()

	for {
		conn, err := ln.Accept()
		if err != nil {
			if s.isClosedOrDraining() || errors.Is(err, net.ErrClosed) {
				return ErrServerClosed
			}
			return err
		}
		sc := &serverConn{
			server: s,
			conn:   conn,
			active: make(map[uint64]context.CancelFunc),
		}
		s.mu.Lock()
		if s.closed || s.draining {
			s.mu.Unlock()
			_ = conn.Close()
			return ErrServerClosed
		}
		s.conns[sc] = struct{}{}
		s.connWG.Add(1)
		s.mu.Unlock()

		go sc.serve()
	}
}

// Shutdown gracefully stops accepting new connections, allows in-flight RPCs to
// complete within ctx, and then closes active connections.
func (s *Server) Shutdown(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.draining = true
	for ln := range s.listeners {
		_ = ln.Close()
	}
	conns := make([]*serverConn, 0, len(s.conns))
	for sc := range s.conns {
		conns = append(conns, sc)
	}
	s.mu.Unlock()

	for _, sc := range conns {
		sc.beginDrain()
	}

	done := make(chan struct{})
	go func() {
		s.inFlight.Wait()
		s.connWG.Wait()
		close(done)
	}()

	select {
	case <-done:
		_ = s.Close()
		return nil
	case <-ctx.Done():
		_ = s.Close()
		<-done
		return ctx.Err()
	}
}

// Close immediately closes all listeners and active connections without waiting
// for graceful drain.
func (s *Server) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		s.connWG.Wait()
		return nil
	}
	s.closed = true
	s.draining = true
	s.cancel()
	for ln := range s.listeners {
		_ = ln.Close()
	}
	conns := make([]*serverConn, 0, len(s.conns))
	for sc := range s.conns {
		conns = append(conns, sc)
	}
	s.mu.Unlock()

	for _, sc := range conns {
		sc.forceClose()
	}
	s.inFlight.Wait()
	s.connWG.Wait()
	return nil
}

func (s *Server) isClosedOrDraining() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closed || s.draining
}

func (s *Server) removeConn(sc *serverConn) {
	s.mu.Lock()
	delete(s.conns, sc)
	s.mu.Unlock()
}

type serverConn struct {
	server *Server
	conn   net.Conn

	writeMu sync.Mutex

	mu       sync.Mutex
	draining bool
	closed   bool
	active   map[uint64]context.CancelFunc
}

func (sc *serverConn) serve() {
	defer func() {
		sc.forceClose()
		sc.server.removeConn(sc)
		sc.server.connWG.Done()
	}()

	br := bufio.NewReaderSize(sc.conn, 32*1024)
	for {
		hdr, payload, err := readFrame(br, sc.server.maxFrameSize)
		if err != nil {
			return
		}
		if hdr.isResponse() {
			return
		}
		if hdr.Op == opCancel {
			if cancel := sc.popCancel(hdr.RequestID); cancel != nil {
				cancel()
			}
			continue
		}

		reqCtx, cancel := sc.newRequestContext(hdr.DeadlineNs)

		sc.mu.Lock()
		if sc.draining || sc.closed {
			sc.mu.Unlock()
			cancel()
			return
		}
		if _, exists := sc.active[hdr.RequestID]; exists {
			sc.mu.Unlock()
			cancel()
			if err := sc.writeError(hdr.Op, hdr.RequestID, fmt.Errorf("rpc: duplicate request id %d", hdr.RequestID)); err != nil {
				return
			}
			continue
		}
		sc.active[hdr.RequestID] = cancel
		sc.server.inFlight.Add(1)
		sc.mu.Unlock()

		go sc.handleRequest(hdr, payload, reqCtx, cancel)
	}
}

func (sc *serverConn) newRequestContext(deadlineNs int64) (context.Context, context.CancelFunc) {
	base := sc.server.baseCtx
	var cancelTimeout context.CancelFunc
	if eff := faricas.RpcEffectiveTimeoutNs(deadlineNs, int64(sc.server.handlerTimeout)); eff > 0 {
		base, cancelTimeout = context.WithTimeout(base, time.Duration(eff))
	}
	reqCtx, cancel := context.WithCancel(base)
	return reqCtx, func() {
		cancel()
		if cancelTimeout != nil {
			cancelTimeout()
		}
	}
}

func (sc *serverConn) handleRequest(hdr frameHeader, payload []byte, reqCtx context.Context, cancel context.CancelFunc) {
	defer sc.server.inFlight.Done()
	defer sc.finishRequest(hdr.RequestID, cancel)

	status, respPayload := sc.dispatch(reqCtx, hdr.Op, payload)
	if sc.isClosed() {
		return
	}

	sc.writeMu.Lock()
	if sc.isClosed() {
		sc.writeMu.Unlock()
		return
	}
	err := writeFrame(sc.conn, frameHeader{
		Op:        hdr.Op,
		Flags:     flagResponse,
		Status:    status,
		RequestID: hdr.RequestID,
	}, respPayload, sc.server.maxFrameSize)
	if err != nil && errors.Is(err, ErrMalformedFrame) {
		err = sc.writeErrorLocked(hdr.Op, hdr.RequestID, err)
	}
	sc.writeMu.Unlock()
	if err != nil {
		sc.forceClose()
	}
}

func (sc *serverConn) dispatch(ctx context.Context, op uint8, payload []byte) (uint8, []byte) {
	switch op {
	case opPing:
		if sc.server.isClosedOrDraining() {
			return encodeErrorStatus(cas.ErrClosed)
		}
		return statusOK, nil

	case opGet:
		key, err := decodeGetRequest(payload)
		if err != nil {
			return encodeErrorStatus(err)
		}
		ent, err := sc.server.store.Get(ctx, key)
		if err != nil {
			return encodeErrorStatus(err)
		}
		respPayload, err := encodeEntry(ent, sc.server.maxFrameSize)
		if err != nil {
			return encodeErrorStatus(err)
		}
		return statusOK, respPayload

	case opBatchGet:
		keys, err := decodeBatchGetRequest(payload)
		if err != nil {
			return encodeErrorStatus(err)
		}
		entries, err := sc.server.store.BatchGet(ctx, keys)
		if err != nil {
			return encodeErrorStatus(err)
		}
		respPayload, err := encodeBatchGetResponse(entries, sc.server.maxFrameSize)
		if err != nil {
			return encodeErrorStatus(err)
		}
		return statusOK, respPayload

	case opCompareAndSwap:
		req, err := decodeCASRequest(payload)
		if err != nil {
			return encodeErrorStatus(err)
		}
		ent, err := sc.server.store.CompareAndSwap(ctx, req)
		if err != nil {
			return encodeErrorStatus(err)
		}
		respPayload, err := encodeEntry(ent, sc.server.maxFrameSize)
		if err != nil {
			return encodeErrorStatus(err)
		}
		return statusOK, respPayload

	case opFenceLease:
		req, err := decodeFenceRequest(payload)
		if err != nil {
			return encodeErrorStatus(err)
		}
		lease, err := sc.server.store.FenceLease(ctx, req)
		if err != nil {
			return encodeErrorStatus(err)
		}
		respPayload, err := encodeLease(lease, sc.server.maxFrameSize)
		if err != nil {
			return encodeErrorStatus(err)
		}
		return statusOK, respPayload

	default:
		return encodeErrorStatus(fmt.Errorf("%w: unknown op %d", ErrMalformedFrame, op))
	}
}

func (sc *serverConn) writeError(op uint8, reqID uint64, err error) error {
	sc.writeMu.Lock()
	defer sc.writeMu.Unlock()
	return sc.writeErrorLocked(op, reqID, err)
}

func (sc *serverConn) writeErrorLocked(op uint8, reqID uint64, err error) error {
	if sc.isClosed() {
		return ErrServerClosed
	}
	status, payload := encodeErrorStatus(err)
	return writeFrame(sc.conn, frameHeader{
		Op:        op,
		Flags:     flagResponse,
		Status:    status,
		RequestID: reqID,
	}, payload, sc.server.maxFrameSize)
}

func (sc *serverConn) popCancel(reqID uint64) context.CancelFunc {
	sc.mu.Lock()
	defer sc.mu.Unlock()
	cancel := sc.active[reqID]
	return cancel
}

func (sc *serverConn) finishRequest(reqID uint64, cancel context.CancelFunc) {
	cancel()
	sc.mu.Lock()
	delete(sc.active, reqID)
	shouldClose := sc.draining && len(sc.active) == 0 && !sc.closed
	if shouldClose {
		sc.closed = true
	}
	sc.mu.Unlock()
	if shouldClose {
		_ = sc.conn.Close()
	}
}

func (sc *serverConn) beginDrain() {
	sc.mu.Lock()
	sc.draining = true
	shouldClose := len(sc.active) == 0 && !sc.closed
	if shouldClose {
		sc.closed = true
	}
	sc.mu.Unlock()
	if shouldClose {
		_ = sc.conn.Close()
	}
}

func (sc *serverConn) forceClose() {
	sc.mu.Lock()
	alreadyClosed := sc.closed
	sc.closed = true
	sc.draining = true
	cancels := make([]context.CancelFunc, 0, len(sc.active))
	for _, cancel := range sc.active {
		cancels = append(cancels, cancel)
	}
	sc.mu.Unlock()

	for _, cancel := range cancels {
		cancel()
	}
	if !alreadyClosed {
		_ = sc.conn.Close()
	}
}

func (sc *serverConn) isClosed() bool {
	sc.mu.Lock()
	defer sc.mu.Unlock()
	return sc.closed
}
