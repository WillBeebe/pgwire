package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/WillBeebe/pgwire/auth"
	"github.com/WillBeebe/pgwire/cas"
	"github.com/WillBeebe/pgwire/cas/mem"
	"github.com/WillBeebe/pgwire/cas/pg"
	"github.com/WillBeebe/pgwire/cas/rpc"
	"github.com/WillBeebe/pgwire/cas/wal"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if err := run(ctx, os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintf(os.Stderr, "casd: %v\n", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("casd", flag.ContinueOnError)
	fs.SetOutput(stderr)

	listenAddr := fs.String("listen", "", "TCP listen address (e.g. 127.0.0.1:7070)")
	unixPath := fs.String("unix", "", "Unix domain socket path")
	backend := fs.String("backend", "mem", "Storage backend (mem|wal|pg)")
	walDir := fs.String("wal-dir", "", "WAL directory path (required when -backend=wal)")
	pgAddr := fs.String("pg-addr", "", "PostgreSQL TCP address host:port (required when -backend=pg)")
	pgUser := fs.String("pg-user", "postgres", "PostgreSQL role name (when -backend=pg)")
	pgPassword := fs.String("pg-password", "", "PostgreSQL password (when -backend=pg)")
	pgDatabase := fs.String("pg-database", "", "PostgreSQL database name (when -backend=pg)")
	pgTable := fs.String("pg-table", "cas_entries", "PostgreSQL CAS table name (when -backend=pg)")
	pgSSLMode := fs.String("pg-sslmode", string(auth.SSLPrefer), "PostgreSQL SSL mode: disable|allow|prefer|require|verify-ca|verify-full (when -backend=pg)")
	pgEnsureSchema := fs.Bool("pg-ensure-schema", false, "Create PostgreSQL CAS table on startup if missing (when -backend=pg)")
	shutdownTimeout := fs.Duration("shutdown-timeout", 5*time.Second, "Graceful shutdown drain timeout")

	if err := fs.Parse(args); err != nil {
		return err
	}
	if *listenAddr == "" && *unixPath == "" {
		return errors.New("at least one of -listen or -unix must be specified")
	}

	store, closer, err := openStore(ctx, storeConfig{
		backend:        *backend,
		walDir:         *walDir,
		pgAddr:         *pgAddr,
		pgUser:         *pgUser,
		pgPassword:     *pgPassword,
		pgDatabase:     *pgDatabase,
		pgTable:        *pgTable,
		pgSSLMode:      *pgSSLMode,
		pgEnsureSchema: *pgEnsureSchema,
	})
	if err != nil {
		return err
	}
	defer func() {
		if closer != nil {
			_ = closer.Close()
		}
	}()

	var listeners []net.Listener
	closeListeners := func() {
		for _, ln := range listeners {
			_ = ln.Close()
		}
	}

	var tcpLn net.Listener
	if *listenAddr != "" {
		ln, err := net.Listen("tcp", *listenAddr)
		if err != nil {
			return fmt.Errorf("listen tcp %q: %w", *listenAddr, err)
		}
		tcpLn = ln
		listeners = append(listeners, ln)
	}

	var unixLn net.Listener
	if *unixPath != "" {
		if err := prepareUnixSocket(*unixPath); err != nil {
			closeListeners()
			return fmt.Errorf("prepare unix socket %q: %w", *unixPath, err)
		}
		ln, err := net.Listen("unix", *unixPath)
		if err != nil {
			closeListeners()
			return fmt.Errorf("listen unix %q: %w", *unixPath, err)
		}
		unixLn = ln
		listeners = append(listeners, ln)
	}

	srv := rpc.NewServer(store)
	serveErrCh := make(chan error, len(listeners))
	for _, ln := range listeners {
		l := ln
		go func() {
			serveErrCh <- srv.Serve(l)
		}()
	}

	if tcpLn != nil {
		fmt.Fprintf(stdout, "casd listening tcp=%s\n", tcpLn.Addr().String())
	}
	if unixLn != nil {
		fmt.Fprintf(stdout, "casd listening unix=%s\n", unixLn.Addr().String())
	}

	var runErr error
	var pending int = len(listeners)
	select {
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), *shutdownTimeout)
		defer cancel()
		if err := srv.Shutdown(shutCtx); err != nil && !errors.Is(err, context.DeadlineExceeded) {
			runErr = err
		}
		for range pending {
			if err := <-serveErrCh; err != nil && !errors.Is(err, rpc.ErrServerClosed) && runErr == nil {
				runErr = err
			}
		}
	case err := <-serveErrCh:
		pending--
		if err != nil && !errors.Is(err, rpc.ErrServerClosed) {
			runErr = err
		}
		_ = srv.Close()
		for range pending {
			if err2 := <-serveErrCh; err2 != nil && !errors.Is(err2, rpc.ErrServerClosed) && runErr == nil {
				runErr = err2
			}
		}
	}

	if closer != nil {
		if err := closer.Close(); err != nil && runErr == nil {
			runErr = err
		}
		closer = nil
	}
	if *unixPath != "" {
		_ = os.Remove(*unixPath)
	}
	return runErr
}

type storeConfig struct {
	backend        string
	walDir         string
	pgAddr         string
	pgUser         string
	pgPassword     string
	pgDatabase     string
	pgTable        string
	pgSSLMode      string
	pgEnsureSchema bool
}

func openStore(ctx context.Context, cfg storeConfig) (cas.Store, io.Closer, error) {
	switch cfg.backend {
	case "mem":
		m := mem.New()
		return m, m, nil
	case "wal":
		if cfg.walDir == "" {
			return nil, nil, errors.New("-wal-dir is required when -backend=wal")
		}
		w, err := wal.OpenCASStore(cfg.walDir)
		if err != nil {
			return nil, nil, fmt.Errorf("open wal store %q: %w", cfg.walDir, err)
		}
		return w, w, nil
	case "pg":
		if cfg.pgAddr == "" {
			return nil, nil, errors.New("-pg-addr is required when -backend=pg")
		}
		sslMode, err := parsePGSSLMode(cfg.pgSSLMode)
		if err != nil {
			return nil, nil, err
		}
		pgCfg := pg.Config{
			Addr:     cfg.pgAddr,
			User:     cfg.pgUser,
			Password: cfg.pgPassword,
			Database: cfg.pgDatabase,
			Table:    cfg.pgTable,
			SSLMode:  sslMode,
		}
		if sslMode == auth.SSLVerifyFull {
			if host, _, splitErr := net.SplitHostPort(cfg.pgAddr); splitErr == nil && host != "" {
				pgCfg.TLSConfig = &tls.Config{ServerName: host}
			}
		}
		store, err := pg.Open(ctx, pgCfg)
		if err != nil {
			return nil, nil, fmt.Errorf("open pg store %q: %w", cfg.pgAddr, err)
		}
		if cfg.pgEnsureSchema {
			if err := store.EnsureSchema(ctx); err != nil {
				_ = store.Close()
				return nil, nil, fmt.Errorf("ensure pg schema: %w", err)
			}
		}
		return store, store, nil
	default:
		return nil, nil, fmt.Errorf("unsupported backend %q (supported: mem, wal, pg)", cfg.backend)
	}
}

func parsePGSSLMode(raw string) (auth.SSLMode, error) {
	if raw == "" {
		return auth.SSLPrefer, nil
	}
	mode := auth.SSLMode(raw)
	switch mode {
	case auth.SSLDisable,
		auth.SSLAllow,
		auth.SSLPrefer,
		auth.SSLRequire,
		auth.SSLVerifyCA,
		auth.SSLVerifyFull:
		return mode, nil
	default:
		return "", fmt.Errorf("%w: %q", auth.ErrInvalidSSLMode, raw)
	}
}

func prepareUnixSocket(path string) error {
	dir := filepath.Dir(path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return err
		}
	}
	info, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if info.Mode()&os.ModeSocket == 0 {
		return fmt.Errorf("path exists and is not a socket")
	}
	// Probe if an active listener is currently bound to this socket before removing.
	conn, dialErr := net.DialTimeout("unix", path, 200*time.Millisecond)
	if dialErr == nil {
		_ = conn.Close()
		return fmt.Errorf("unix socket is already in use")
	}
	return os.Remove(path)
}
