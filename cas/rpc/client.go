package rpc

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/WillBeebe/pgwire/cas"
	"github.com/WillBeebe/pgwire/cas/internal/faricas"
)

// ClientOption configures a Client.
type ClientOption func(*clientConfig)

type clientConfig struct {
	maxFrameSize int
	dialTimeout  time.Duration
}

// WithClientMaxFrameSize sets the maximum payload size in bytes accepted or sent per RPC frame.
func WithClientMaxFrameSize(n int) ClientOption {
	return func(cfg *clientConfig) {
		if n > 0 {
			cfg.maxFrameSize = n
		}
	}
}

// WithDialTimeout sets a default dial timeout when Dial or DialContext is called.
func WithDialTimeout(d time.Duration) ClientOption {
	return func(cfg *clientConfig) {
		if d > 0 {
			cfg.dialTimeout = d
		}
	}
}

type rpcResponse struct {
	payload []byte
	err     error
}

// Client is a thread-safe framed RPC client implementing cas.Store over TCP
// or Unix domain sockets.
type Client struct {
	conn         net.Conn
	maxFrameSize int

	writeMu sync.Mutex

	mu            sync.Mutex
	closed        bool
	connErr       error
	pending       map[uint64]chan rpcResponse
	closeOnce     sync.Once
	connCloseOnce sync.Once
	doneCh        chan struct{}
	readDone      chan struct{}

	nextID atomic.Uint64
	wg     sync.WaitGroup
}

var _ cas.Store = (*Client)(nil)

// Dial connects to an RPC Server at network ("tcp" or "unix") and address.
func Dial(network, address string, opts ...ClientOption) (*Client, error) {
	return DialContext(context.Background(), network, address, opts...)
}

// DialContext connects to an RPC Server using ctx and optional ClientOptions.
func DialContext(ctx context.Context, network, address string, opts ...ClientOption) (*Client, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	cfg := clientConfig{
		maxFrameSize: defaultMaxFrameSize,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}

	dialCtx := ctx
	var cancel context.CancelFunc
	if cfg.dialTimeout > 0 {
		dialCtx, cancel = context.WithTimeout(ctx, cfg.dialTimeout)
		defer cancel()
	}

	var d net.Dialer
	conn, err := d.DialContext(dialCtx, network, address)
	if err != nil {
		return nil, err
	}
	return NewClient(conn, opts...), nil
}

// NewClient wraps an established net.Conn in a framed RPC Client.
func NewClient(conn net.Conn, opts ...ClientOption) *Client {
	cfg := clientConfig{
		maxFrameSize: defaultMaxFrameSize,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}

	doneCh := make(chan struct{})
	readDone := make(chan struct{})
	c := &Client{
		conn:         conn,
		maxFrameSize: cfg.maxFrameSize,
		pending:      make(map[uint64]chan rpcResponse),
		doneCh:       doneCh,
		readDone:     readDone,
	}
	if conn == nil {
		c.closed = true
		close(doneCh)
		close(readDone)
		return c
	}

	go c.readLoop()
	return c
}

// Close shuts down the underlying connection and fails all pending and future calls
// with cas.ErrClosed. Close is idempotent.
func (c *Client) Close() error {
	if c == nil {
		return nil
	}

	c.mu.Lock()
	c.closed = true
	for id, ch := range c.pending {
		delete(c.pending, id)
		ch <- rpcResponse{err: cas.ErrClosed}
	}
	c.closeOnce.Do(func() {
		close(c.doneCh)
	})
	c.mu.Unlock()

	closeErr := c.closeConn()
	<-c.readDone
	c.wg.Wait()
	return closeErr
}

func (c *Client) closeConn() error {
	var err error
	c.connCloseOnce.Do(func() {
		if c.conn != nil {
			err = c.conn.Close()
		}
	})
	return err
}

// Ping verifies end-to-end connectivity and server readiness.
func (c *Client) Ping(ctx context.Context) error {
	_, err := c.call(ctx, opPing, nil)
	return err
}

func (c *Client) precheck(ctx context.Context) error {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	if c == nil {
		return cas.ErrClosed
	}
	return c.terminalErr()
}

// Get retrieves the current Entry for key, or returns cas.ErrNotFound if absent.
func (c *Client) Get(ctx context.Context, key string) (cas.Entry, error) {
	if err := c.precheck(ctx); err != nil {
		return cas.Entry{}, err
	}
	reqPayload, err := encodeGetRequest(key, c.maxFrameSize)
	if err != nil {
		return cas.Entry{}, err
	}
	payload, err := c.call(ctx, opGet, reqPayload)
	if err != nil {
		return cas.Entry{}, err
	}
	return decodeEntry(payload)
}

// BatchGet retrieves entries for all existing keys in keys.
func (c *Client) BatchGet(ctx context.Context, keys []string) (map[string]cas.Entry, error) {
	if err := c.precheck(ctx); err != nil {
		return nil, err
	}
	reqPayload, err := encodeBatchGetRequest(keys, c.maxFrameSize)
	if err != nil {
		return nil, err
	}
	payload, err := c.call(ctx, opBatchGet, reqPayload)
	if err != nil {
		return nil, err
	}
	return decodeBatchGetResponse(payload)
}

// CompareAndSwap atomically verifies fencing/lease state and ExpectedVersion
// on the server and stores a defensive copy of req.Value.
func (c *Client) CompareAndSwap(ctx context.Context, req cas.CASRequest) (cas.Entry, error) {
	if err := c.precheck(ctx); err != nil {
		return cas.Entry{}, err
	}
	reqPayload, err := encodeCASRequest(req, c.maxFrameSize)
	if err != nil {
		return cas.Entry{}, err
	}
	payload, err := c.call(ctx, opCompareAndSwap, reqPayload)
	if err != nil {
		return cas.Entry{}, err
	}
	return decodeEntry(payload)
}

// FenceLease atomically advances the fencing epoch for req.Key on the server
// and returns the newly issued Lease.
func (c *Client) FenceLease(ctx context.Context, req cas.FenceRequest) (cas.Lease, error) {
	if err := c.precheck(ctx); err != nil {
		return cas.Lease{}, err
	}
	reqPayload, err := encodeFenceRequest(req, c.maxFrameSize)
	if err != nil {
		return cas.Lease{}, err
	}
	payload, err := c.call(ctx, opFenceLease, reqPayload)
	if err != nil {
		return cas.Lease{}, err
	}
	return decodeLease(payload)
}

func (c *Client) call(ctx context.Context, op uint8, reqPayload []byte) ([]byte, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if c == nil {
		return nil, cas.ErrClosed
	}

	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil, cas.ErrClosed
	}
	if c.connErr != nil {
		err := c.connErr
		c.mu.Unlock()
		return nil, err
	}
	reqID := c.nextID.Add(1)
	respCh := make(chan rpcResponse, 1)
	c.pending[reqID] = respCh
	c.mu.Unlock()

	c.writeMu.Lock()
	if err := ctx.Err(); err != nil {
		c.writeMu.Unlock()
		c.removePending(reqID)
		return nil, err
	}
	if err := c.terminalErr(); err != nil {
		c.writeMu.Unlock()
		c.removePending(reqID)
		return nil, err
	}
	var deadlineNs int64
	if dl, ok := ctx.Deadline(); ok {
		valid := faricas.RpcValidateDeadlineNs(true, time.Until(dl).Nanoseconds())
		if !valid.F0 {
			c.writeMu.Unlock()
			c.removePending(reqID)
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			return nil, context.DeadlineExceeded
		}
		deadlineNs = valid.F1
	}
	writeErr := writeFrame(c.conn, frameHeader{
		Op:         op,
		RequestID:  reqID,
		DeadlineNs: deadlineNs,
	}, reqPayload, c.maxFrameSize)
	c.writeMu.Unlock()

	if writeErr != nil {
		c.removePending(reqID)
		if term := c.terminalErr(); term != nil {
			return nil, term
		}
		c.failConn(writeErr)
		return nil, c.terminalErr()
	}

	select {
	case resp := <-respCh:
		return resp.payload, resp.err
	case <-ctx.Done():
		c.removePending(reqID)
		ctxErr := ctx.Err()
		if deadlineNs == 0 || !errors.Is(ctxErr, context.DeadlineExceeded) {
			c.sendCancelAsync(reqID)
		}
		return nil, ctxErr
	case <-c.doneCh:
		return nil, c.terminalErr()
	}
}

func (c *Client) readLoop() {
	defer close(c.readDone)
	br := bufio.NewReaderSize(c.conn, 32*1024)
	for {
		hdr, payload, err := readFrame(br, c.maxFrameSize)
		if err != nil {
			c.failConn(err)
			return
		}
		if !hdr.isResponse() {
			continue
		}

		respErr := decodeStatusError(hdr.Status, payload)
		var respPayload []byte
		if respErr == nil {
			respPayload = payload
		}

		c.mu.Lock()
		ch, ok := c.pending[hdr.RequestID]
		if ok {
			delete(c.pending, hdr.RequestID)
		}
		c.mu.Unlock()
		if ok {
			ch <- rpcResponse{payload: respPayload, err: respErr}
		}
	}
}

func (c *Client) removePending(reqID uint64) {
	c.mu.Lock()
	delete(c.pending, reqID)
	c.mu.Unlock()
}

func (c *Client) terminalErr() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return cas.ErrClosed
	}
	return c.connErr
}

func (c *Client) failConn(err error) {
	wrapped := fmt.Errorf("rpc: connection closed: %w", err)

	c.mu.Lock()
	if !c.closed && c.connErr == nil {
		c.connErr = wrapped
	}
	termErr := c.connErr
	if c.closed {
		termErr = cas.ErrClosed
	}
	for id, ch := range c.pending {
		delete(c.pending, id)
		ch <- rpcResponse{err: termErr}
	}
	c.closeOnce.Do(func() {
		close(c.doneCh)
	})
	c.mu.Unlock()
	_ = c.closeConn()
}

func (c *Client) sendCancelAsync(reqID uint64) {
	c.mu.Lock()
	if c.closed || c.connErr != nil {
		c.mu.Unlock()
		return
	}
	c.wg.Add(1)
	c.mu.Unlock()

	go func() {
		defer c.wg.Done()
		c.writeMu.Lock()
		defer c.writeMu.Unlock()
		if c.terminalErr() != nil {
			return
		}
		_ = writeFrame(c.conn, frameHeader{
			Op:        opCancel,
			RequestID: reqID,
		}, nil, c.maxFrameSize)
	}()
}
