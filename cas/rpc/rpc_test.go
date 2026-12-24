package rpc_test

import (
	"bytes"
	"context"
	"errors"
	"net"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/WillBeebe/pgwire/cas"
	"github.com/WillBeebe/pgwire/cas/mem"
	"github.com/WillBeebe/pgwire/cas/rpc"
	"github.com/WillBeebe/pgwire/cas/wal"
)

func startTestServerClient(t *testing.T, network, address string, store cas.Store, srvOpts ...rpc.ServerOption) (*rpc.Server, *rpc.Client) {
	t.Helper()
	ln, err := net.Listen(network, address)
	if err != nil {
		t.Fatalf("net.Listen(%q, %q) err = %v", network, address, err)
	}

	srv := rpc.NewServer(store, srvOpts...)
	serveErrCh := make(chan error, 1)
	go func() {
		serveErrCh <- srv.Serve(ln)
	}()

	client, err := rpc.Dial(network, ln.Addr().String())
	if err != nil {
		_ = srv.Close()
		t.Fatalf("rpc.Dial(%q, %q) err = %v", network, ln.Addr().String(), err)
	}

	t.Cleanup(func() {
		_ = client.Close()
		_ = srv.Close()
		err := <-serveErrCh
		if err != nil && !errors.Is(err, rpc.ErrServerClosed) {
			t.Errorf("Server.Serve err = %v, want ErrServerClosed", err)
		}
	})
	return srv, client
}

func TestConformanceOverTCPAndUnix(t *testing.T) {
	transports := []struct {
		name    string
		network string
		addr    func(t *testing.T) string
	}{
		{
			name:    "TCP",
			network: "tcp",
			addr:    func(t *testing.T) string { return "127.0.0.1:0" },
		},
		{
			name:    "Unix",
			network: "unix",
			addr:    func(t *testing.T) string { return filepath.Join(t.TempDir(), "cas.sock") },
		},
	}

	backends := []struct {
		name string
		open func(t *testing.T) cas.Store
	}{
		{
			name: "MemStore",
			open: func(t *testing.T) cas.Store {
				m := mem.New()
				t.Cleanup(func() { _ = m.Close() })
				return m
			},
		},
		{
			name: "WALStore",
			open: func(t *testing.T) cas.Store {
				w, err := wal.OpenCASStore(t.TempDir())
				if err != nil {
					t.Fatalf("OpenCASStore err = %v", err)
				}
				t.Cleanup(func() { _ = w.Close() })
				return w
			},
		},
	}

	for _, tr := range transports {
		for _, be := range backends {
			t.Run(tr.name+"/"+be.name, func(t *testing.T) {
				cas.RunStoreConformance(t, func(t *testing.T) cas.Store {
					store := be.open(t)
					_, client := startTestServerClient(t, tr.network, tr.addr(t), store)
					if err := client.Ping(context.Background()); err != nil {
						t.Fatalf("Ping err = %v", err)
					}
					return client
				})
			})
		}
	}
}

func TestNilVsEmptyValueLosslessOverRPC(t *testing.T) {
	m := mem.New()
	defer func() { _ = m.Close() }()
	_, client := startTestServerClient(t, "tcp", "127.0.0.1:0", m)

	ctx := context.Background()
	nilEnt, err := client.CompareAndSwap(ctx, cas.CASRequest{Key: "k-nil", Value: nil})
	if err != nil {
		t.Fatalf("CAS k-nil err = %v", err)
	}
	if nilEnt.Value != nil {
		t.Fatalf("CAS k-nil Value = %#v, want nil", nilEnt.Value)
	}

	emptyEnt, err := client.CompareAndSwap(ctx, cas.CASRequest{Key: "k-empty", Value: []byte{}})
	if err != nil {
		t.Fatalf("CAS k-empty err = %v", err)
	}
	if emptyEnt.Value == nil || len(emptyEnt.Value) != 0 {
		t.Fatalf("CAS k-empty Value = %#v, want non-nil empty slice", emptyEnt.Value)
	}

	got, err := client.BatchGet(ctx, []string{"k-nil", "k-empty"})
	if err != nil {
		t.Fatalf("BatchGet err = %v", err)
	}
	if got["k-nil"].Value != nil {
		t.Fatalf("BatchGet k-nil = %#v, want nil", got["k-nil"].Value)
	}
	if got["k-empty"].Value == nil || len(got["k-empty"].Value) != 0 {
		t.Fatalf("BatchGet k-empty = %#v, want non-nil empty slice", got["k-empty"].Value)
	}
}

type blockingStore struct {
	cas.Store
	entered   chan struct{}
	serverErr chan error
	release   chan struct{}
}

func (b *blockingStore) Get(ctx context.Context, key string) (cas.Entry, error) {
	select {
	case b.entered <- struct{}{}:
	default:
	}
	select {
	case <-ctx.Done():
		b.serverErr <- ctx.Err()
		return cas.Entry{}, ctx.Err()
	case <-b.release:
		return b.Store.Get(ctx, key)
	}
}

func TestContextDeadlineAndCancellationPropagation(t *testing.T) {
	t.Run("deadline_exceeded", func(t *testing.T) {
		bs := &blockingStore{
			Store:     mem.New(),
			entered:   make(chan struct{}, 1),
			serverErr: make(chan error, 1),
			release:   make(chan struct{}),
		}
		defer close(bs.release)

		_, client := startTestServerClient(t, "tcp", "127.0.0.1:0", bs)

		ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
		defer cancel()

		_, err := client.Get(ctx, "slow")
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("client.Get err = %v, want context.DeadlineExceeded", err)
		}

		select {
		case sErr := <-bs.serverErr:
			if !errors.Is(sErr, context.DeadlineExceeded) {
				t.Fatalf("server handler ctx err = %v, want context.DeadlineExceeded", sErr)
			}
		case <-time.After(time.Second):
			t.Fatal("timed out waiting for server handler deadline cancellation")
		}
	})

	t.Run("midflight_cancel", func(t *testing.T) {
		bs := &blockingStore{
			Store:     mem.New(),
			entered:   make(chan struct{}, 1),
			serverErr: make(chan error, 1),
			release:   make(chan struct{}),
		}
		defer close(bs.release)

		_, client := startTestServerClient(t, "unix", filepath.Join(t.TempDir(), "cancel.sock"), bs)

		ctx, cancel := context.WithCancel(context.Background())
		errCh := make(chan error, 1)
		go func() {
			_, err := client.Get(ctx, "slow")
			errCh <- err
		}()

		select {
		case <-bs.entered:
		case <-time.After(time.Second):
			t.Fatal("server handler never started")
		}

		cancel()

		select {
		case cErr := <-errCh:
			if !errors.Is(cErr, context.Canceled) {
				t.Fatalf("client.Get err = %v, want context.Canceled", cErr)
			}
		case <-time.After(time.Second):
			t.Fatal("client.Get did not return after cancel")
		}

		select {
		case sErr := <-bs.serverErr:
			if !errors.Is(sErr, context.Canceled) {
				t.Fatalf("server handler ctx err = %v, want context.Canceled", sErr)
			}
		case <-time.After(time.Second):
			t.Fatal("server handler did not observe opCancel")
		}
	})

	t.Run("timeout_with_early_cancel", func(t *testing.T) {
		bs := &blockingStore{
			Store:     mem.New(),
			entered:   make(chan struct{}, 1),
			serverErr: make(chan error, 1),
			release:   make(chan struct{}),
		}
		defer close(bs.release)

		_, client := startTestServerClient(t, "tcp", "127.0.0.1:0", bs)

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		errCh := make(chan error, 1)
		go func() {
			_, err := client.Get(ctx, "slow")
			errCh <- err
		}()

		select {
		case <-bs.entered:
		case <-time.After(time.Second):
			t.Fatal("server handler never started")
		}

		cancel()

		select {
		case cErr := <-errCh:
			if !errors.Is(cErr, context.Canceled) {
				t.Fatalf("client.Get err = %v, want context.Canceled", cErr)
			}
		case <-time.After(time.Second):
			t.Fatal("client.Get did not return after early cancel")
		}

		select {
		case sErr := <-bs.serverErr:
			if !errors.Is(sErr, context.Canceled) {
				t.Fatalf("server handler ctx err = %v, want context.Canceled", sErr)
			}
		case <-time.After(time.Second):
			t.Fatal("server handler did not observe early opCancel")
		}
	})
}

func TestGracefulShutdownDrainsInFlightRPC(t *testing.T) {
	inner := mem.New()
	if _, err := inner.CompareAndSwap(context.Background(), cas.CASRequest{
		Key:   "ready",
		Value: []byte("ok"),
	}); err != nil {
		t.Fatal(err)
	}

	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	bs := &blockingStore{
		Store:     inner,
		entered:   entered,
		serverErr: make(chan error, 1),
		release:   release,
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := rpc.NewServer(bs)
	serveDone := make(chan error, 1)
	go func() { serveDone <- srv.Serve(ln) }()

	client, err := rpc.Dial("tcp", ln.Addr().String())
	if err != nil {
		_ = srv.Close()
		t.Fatal(err)
	}
	defer func() { _ = client.Close() }()

	type getResult struct {
		ent cas.Entry
		err error
	}
	resCh := make(chan getResult, 1)
	go func() {
		ent, err := client.Get(context.Background(), "ready")
		resCh <- getResult{ent: ent, err: err}
	}()

	<-entered

	shutdownDone := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		shutdownDone <- srv.Shutdown(ctx)
	}()

	// Ensure Shutdown waits while in-flight RPC is still running.
	select {
	case err := <-shutdownDone:
		t.Fatalf("Shutdown returned prematurely while RPC was in-flight: %v", err)
	case <-time.After(30 * time.Millisecond):
	}

	// Let in-flight RPC finish.
	close(release)

	res := <-resCh
	if res.err != nil || !bytes.Equal(res.ent.Value, []byte("ok")) {
		t.Fatalf("in-flight Get = (%+v, %v), want ok", res.ent, res.err)
	}

	if err := <-shutdownDone; err != nil {
		t.Fatalf("Shutdown err = %v", err)
	}
	if err := <-serveDone; !errors.Is(err, rpc.ErrServerClosed) {
		t.Fatalf("Serve err = %v, want ErrServerClosed", err)
	}
}

func TestPingAndConnectionFailure(t *testing.T) {
	m := mem.New()
	defer func() { _ = m.Close() }()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := rpc.NewServer(m)
	serveErr := make(chan error, 1)
	go func() { serveErr <- srv.Serve(ln) }()

	client, err := rpc.DialContext(context.Background(), "tcp", ln.Addr().String(), rpc.WithDialTimeout(time.Second))
	if err != nil {
		t.Fatal(err)
	}

	if err := client.Ping(context.Background()); err != nil {
		t.Fatalf("Ping err = %v", err)
	}
	if srv.Addr() == nil {
		t.Fatalf("Server.Addr() = nil while serving")
	}

	_ = srv.Close()
	<-serveErr

	// Subsequent RPC after server close fails with connection error.
	if err := client.Ping(context.Background()); err == nil {
		t.Fatal("Ping after server close unexpectedly succeeded")
	}

	// Closing client is idempotent and yields ErrClosed.
	if err := client.Close(); err != nil {
		t.Fatalf("first client.Close() err = %v", err)
	}
	if err := client.Close(); err != nil {
		t.Fatalf("second client.Close() err = %v", err)
	}
	if err := client.Ping(context.Background()); !errors.Is(err, cas.ErrClosed) {
		t.Fatalf("Ping after client.Close() err = %v, want ErrClosed", err)
	}
}

func TestMalformedWireFrameAndMaxFrameSize(t *testing.T) {
	m := mem.New()
	defer func() { _ = m.Close() }()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := rpc.NewServer(m, rpc.WithMaxFrameSize(64))
	go func() { _ = srv.Serve(ln) }()
	defer func() { _ = srv.Close() }()

	// Client sending oversized payload triggers failure and closes cleanly.
	client, err := rpc.Dial("tcp", ln.Addr().String(), rpc.WithClientMaxFrameSize(64))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = client.Close() }()

	if _, err := client.CompareAndSwap(context.Background(), cas.CASRequest{
		Key:   "big",
		Value: bytes.Repeat([]byte("a"), 128),
	}); !errors.Is(err, rpc.ErrMalformedFrame) {
		t.Fatalf("oversized CAS err = %v, want ErrMalformedFrame", err)
	}

	// Raw garbage bytes sent to server must be rejected cleanly without panicking.
	rawConn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	_, _ = rawConn.Write([]byte("NOT_CASR_GARBAGE_BYTES_0123456789"))
	var buf [16]byte
	_ = rawConn.SetReadDeadline(time.Now().Add(time.Second))
	_, readErr := rawConn.Read(buf[:])
	_ = rawConn.Close()
	if readErr == nil {
		t.Fatal("expected server to close connection on malformed magic")
	}

	// Server remains healthy for legitimate clients.
	c2, err := rpc.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c2.Close() }()
	if err := c2.Ping(context.Background()); err != nil {
		t.Fatalf("healthy client Ping err = %v", err)
	}
}

type writeFailListener struct {
	net.Listener
	failErr error
}

func (l *writeFailListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &writeFailConn{Conn: c, failErr: l.failErr}, nil
}

type writeFailConn struct {
	net.Conn
	failErr error
}

func (c *writeFailConn) Write(_ []byte) (int, error) {
	return 0, c.failErr
}

func callNoHang(t *testing.T, opName string, fn func() error) error {
	t.Helper()
	errCh := make(chan error, 1)
	go func() {
		errCh <- fn()
	}()
	select {
	case err := <-errCh:
		return err
	case <-time.After(2 * time.Second):
		t.Fatalf("%s hung waiting for response", opName)
		return nil
	}
}

func TestOversizedResponseAndWriteErrorDoNotHangClient(t *testing.T) {
	t.Run("cas_and_batch_response_exceed_max_frame_size", func(t *testing.T) {
		m := mem.New()
		defer func() { _ = m.Close() }()

		_, client := startTestServerClient(t, "tcp", "127.0.0.1:0", m, rpc.WithMaxFrameSize(64))

		// CAS request: Key="k" (5B) + ExpVer(8B) + Value(4+30B) + Token(4B) + Epoch(8B) = 59B <= 64B.
		// CAS response: Key="k" (5B) + Value(4+30B) + Ver(8B) + Epoch(8B) + UpdatedAt(13B) = 68B > 64B.
		// Error frame is 57B <= 64B, so server sends ErrMalformedFrame without closing conn.
		err := callNoHang(t, "CompareAndSwap oversized response", func() error {
			_, err := client.CompareAndSwap(context.Background(), cas.CASRequest{
				Key:   "k",
				Value: bytes.Repeat([]byte("x"), 30),
			})
			return err
		})
		if !errors.Is(err, rpc.ErrMalformedFrame) {
			t.Fatalf("CompareAndSwap err = %v, want ErrMalformedFrame", err)
		}

		// Connection remains usable after server returned the error frame.
		if err := callNoHang(t, "Ping after oversized CAS response", func() error {
			return client.Ping(context.Background())
		}); err != nil {
			t.Fatalf("Ping after oversized CAS response err = %v", err)
		}

		// Individual keys fit within 64B, but combined BatchGet response exceeds 64B.
		for _, k := range []string{"a", "b"} {
			if _, err := client.CompareAndSwap(context.Background(), cas.CASRequest{
				Key:   k,
				Value: bytes.Repeat([]byte("v"), 10),
			}); err != nil {
				t.Fatalf("seed %s err = %v", k, err)
			}
		}
		err = callNoHang(t, "BatchGet oversized response", func() error {
			_, err := client.BatchGet(context.Background(), []string{"a", "b"})
			return err
		})
		if !errors.Is(err, rpc.ErrMalformedFrame) {
			t.Fatalf("BatchGet err = %v, want ErrMalformedFrame", err)
		}

		if err := callNoHang(t, "Ping after oversized BatchGet response", func() error {
			return client.Ping(context.Background())
		}); err != nil {
			t.Fatalf("Ping after oversized BatchGet response err = %v", err)
		}
	})

	t.Run("error_frame_also_exceeds_max_frame_size_forces_close", func(t *testing.T) {
		m := mem.New()
		defer func() { _ = m.Close() }()

		// Request: Key="k" (5B) + ExpVer(8B) + Value(4+19B) + Token(4B) + Epoch(8B) = 48B <= 48B.
		// Response: 57B > 48B, and error frame (~57B) > 48B, so server falls back to forceClose.
		_, client := startTestServerClient(t, "tcp", "127.0.0.1:0", m, rpc.WithMaxFrameSize(48))

		err := callNoHang(t, "CompareAndSwap tiny maxFrameSize", func() error {
			_, err := client.CompareAndSwap(context.Background(), cas.CASRequest{
				Key:   "k",
				Value: bytes.Repeat([]byte("y"), 19),
			})
			return err
		})
		if err == nil {
			t.Fatal("CompareAndSwap unexpectedly succeeded when response and error exceed maxFrameSize")
		}
	})

	t.Run("response_socket_write_error_forces_close", func(t *testing.T) {
		m := mem.New()
		defer func() { _ = m.Close() }()

		rawLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		ln := &writeFailListener{
			Listener: rawLn,
			failErr:  errors.New("injected write error"),
		}
		srv := rpc.NewServer(m)
		serveErrCh := make(chan error, 1)
		go func() { serveErrCh <- srv.Serve(ln) }()
		defer func() {
			_ = srv.Close()
			<-serveErrCh
		}()

		client, err := rpc.Dial("tcp", rawLn.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = client.Close() }()

		err = callNoHang(t, "Ping with response write error", func() error {
			return client.Ping(context.Background())
		})
		if err == nil {
			t.Fatal("Ping unexpectedly succeeded on write-failing connection")
		}
	})
}

func TestMultiClientConcurrentStressOverUnix(t *testing.T) {
	w, err := wal.OpenCASStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = w.Close() }()

	sock := filepath.Join(t.TempDir(), "stress.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := rpc.NewServer(w)
	go func() { _ = srv.Serve(ln) }()
	defer func() { _ = srv.Close() }()

	ctx := context.Background()
	const clientsCount = 4
	const opsPerClient = 25

	var wg sync.WaitGroup
	wg.Add(clientsCount)
	for cid := range clientsCount {
		go func(id int) {
			defer wg.Done()
			c, err := rpc.Dial("unix", sock)
			if err != nil {
				t.Errorf("Dial client %d: %v", id, err)
				return
			}
			defer func() { _ = c.Close() }()

			key := "shared"
			for range opsPerClient {
				for {
					var expVer uint64
					cur, err := c.Get(ctx, key)
					if err == nil {
						expVer = cur.Version
					} else if !errors.Is(err, cas.ErrNotFound) {
						t.Errorf("Get: %v", err)
						return
					}
					_, err = c.CompareAndSwap(ctx, cas.CASRequest{
						Key:             key,
						ExpectedVersion: expVer,
						Value:           []byte("val"),
					})
					if err == nil {
						break
					}
					if !errors.Is(err, cas.ErrCASMismatch) {
						t.Errorf("CompareAndSwap: %v", err)
						return
					}
				}
			}
		}(cid)
	}
	wg.Wait()

	final, err := w.Get(ctx, "shared")
	if err != nil {
		t.Fatalf("final Get err = %v", err)
	}
	wantVer := uint64(clientsCount * opsPerClient)
	if final.Version != wantVer {
		t.Fatalf("final Version = %d, want %d", final.Version, wantVer)
	}
}

func TestOversizedPayloadsAndLargeMaxFrameSize(t *testing.T) {
	t.Run("default_64MiB_rejects_oversized_request_and_response_without_silent_zero_frame", func(t *testing.T) {
		m := mem.New()
		defer func() { _ = m.Close() }()
		_, client := startTestServerClient(t, "tcp", "127.0.0.1:0", m)
		ctx := context.Background()

		over64 := make([]byte, (64<<20)+1)
		if _, err := client.CompareAndSwap(ctx, cas.CASRequest{Key: "k", Value: over64}); !errors.Is(err, rpc.ErrMalformedFrame) {
			t.Fatalf("CompareAndSwap(>64MiB) err = %v, want ErrMalformedFrame", err)
		}
		// Pre-send rejection must not write a 0-byte frame or corrupt store/connection.
		if _, err := m.Get(ctx, "k"); !errors.Is(err, cas.ErrNotFound) {
			t.Fatalf("store Get(k) after rejected CAS = %v, want ErrNotFound", err)
		}
		if err := client.Ping(ctx); err != nil {
			t.Fatalf("Ping after rejected CAS err = %v", err)
		}

		// Store a >64 MiB entry directly; server Get/BatchGet must return ErrMalformedFrame (not statusOK with 0B payload).
		if _, err := m.CompareAndSwap(ctx, cas.CASRequest{Key: "huge", Value: over64}); err != nil {
			t.Fatalf("seed huge entry err = %v", err)
		}
		if _, err := client.Get(ctx, "huge"); !errors.Is(err, rpc.ErrMalformedFrame) {
			t.Fatalf("Get(huge >64MiB) err = %v, want ErrMalformedFrame", err)
		}
		if _, err := client.BatchGet(ctx, []string{"huge"}); !errors.Is(err, rpc.ErrMalformedFrame) {
			t.Fatalf("BatchGet(huge >64MiB) err = %v, want ErrMalformedFrame", err)
		}
		if err := client.Ping(ctx); err != nil {
			t.Fatalf("Ping after oversized response err = %v", err)
		}
	})

	t.Run("configured_max_frame_size_above_64MiB_roundtrips", func(t *testing.T) {
		m := mem.New()
		defer func() { _ = m.Close() }()

		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		srv := rpc.NewServer(m, rpc.WithMaxFrameSize(70<<20))
		serveErrCh := make(chan error, 1)
		go func() { serveErrCh <- srv.Serve(ln) }()
		client, err := rpc.Dial("tcp", ln.Addr().String(), rpc.WithClientMaxFrameSize(70<<20))
		if err != nil {
			_ = srv.Close()
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_ = client.Close()
			_ = srv.Close()
			<-serveErrCh
		})

		val65 := make([]byte, 65<<20)
		val65[0] = 0x5A
		val65[len(val65)-1] = 0xA5
		ctx := context.Background()
		ent, err := client.CompareAndSwap(ctx, cas.CASRequest{Key: "big65", Value: val65})
		if err != nil {
			t.Fatalf("CompareAndSwap(65MiB) err = %v", err)
		}
		if len(ent.Value) != len(val65) || ent.Value[0] != 0x5A || ent.Value[len(ent.Value)-1] != 0xA5 {
			t.Fatalf("CompareAndSwap(65MiB) returned corrupted value len=%d", len(ent.Value))
		}
		got, err := client.Get(ctx, "big65")
		if err != nil {
			t.Fatalf("Get(65MiB) err = %v", err)
		}
		if len(got.Value) != len(val65) || got.Value[0] != 0x5A || got.Value[len(got.Value)-1] != 0xA5 {
			t.Fatalf("Get(65MiB) returned corrupted value len=%d", len(got.Value))
		}
	})
}
