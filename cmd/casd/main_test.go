package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/WillBeebe/pgwire/cas"
	"github.com/WillBeebe/pgwire/cas/rpc"
)

func buildCasdBinary(t *testing.T) string {
	t.Helper()
	binPath := filepath.Join(t.TempDir(), "casd")
	cmd := exec.Command("go", "build", "-o", binPath, ".")
	cmd.Env = os.Environ()
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go build casd failed (%v):\n%s", err, string(out))
	}
	return binPath
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.String()
}

type casdProc struct {
	cmd      *exec.Cmd
	tcpAddr  string
	unixAddr string
	stderr   *syncBuffer
	waitOnce sync.Once
	waitErr  error
}

func (p *casdProc) wait() error {
	p.waitOnce.Do(func() {
		p.waitErr = p.cmd.Wait()
	})
	return p.waitErr
}

func startCasdProcess(t *testing.T, binPath string, expectTCP, expectUnix bool, args ...string) *casdProc {
	t.Helper()

	cmd := exec.Command(binPath, args...)
	cmd.Env = os.Environ()

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("StdoutPipe: %v", err)
	}
	stderrBuf := &syncBuffer{}
	cmd.Stderr = stderrBuf

	if err := cmd.Start(); err != nil {
		t.Fatalf("cmd.Start(%v): %v", args, err)
	}

	proc := &casdProc{
		cmd:    cmd,
		stderr: stderrBuf,
	}
	t.Cleanup(func() {
		if cmd.Process != nil && cmd.ProcessState == nil {
			_ = cmd.Process.Kill()
			_ = proc.wait()
		}
	})

	type listenInfo struct {
		tcp  string
		unix string
		err  error
	}
	readyCh := make(chan listenInfo, 1)
	go func() {
		scanner := bufio.NewScanner(stdout)
		var info listenInfo
		for scanner.Scan() {
			line := scanner.Text()
			if v, ok := strings.CutPrefix(line, "casd listening tcp="); ok {
				info.tcp = strings.TrimSpace(v)
			}
			if v, ok := strings.CutPrefix(line, "casd listening unix="); ok {
				info.unix = strings.TrimSpace(v)
			}
			if (!expectTCP || info.tcp != "") && (!expectUnix || info.unix != "") {
				readyCh <- info
				return
			}
		}
		if err := scanner.Err(); err != nil {
			info.err = err
		} else {
			info.err = errors.New("casd stdout closed before listening")
		}
		readyCh <- info
	}()

	select {
	case info := <-readyCh:
		if info.err != nil {
			_ = cmd.Process.Kill()
			_ = proc.wait()
			t.Fatalf("casd failed to start (%v); stderr:\n%s", info.err, stderrBuf.String())
		}
		proc.tcpAddr = info.tcp
		proc.unixAddr = info.unix
		return proc
	case <-time.After(10 * time.Second):
		_ = cmd.Process.Kill()
		_ = proc.wait()
		t.Fatalf("timed out waiting for casd readiness; stderr:\n%s", stderrBuf.String())
		return nil
	}
}

func TestCasdTCPMemGracefulShutdown(t *testing.T) {
	binPath := buildCasdBinary(t)
	proc := startCasdProcess(t, binPath, true, false, "-listen", "127.0.0.1:0", "-backend", "mem")

	client, err := rpc.Dial("tcp", proc.tcpAddr)
	if err != nil {
		t.Fatalf("rpc.Dial(%q) err = %v", proc.tcpAddr, err)
	}
	defer func() { _ = client.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if err := client.Ping(ctx); err != nil {
		t.Fatalf("Ping err = %v", err)
	}

	// Verify 4-op CAS workflow against live casd mem subprocess.
	if _, err := client.Get(ctx, "missing"); !errors.Is(err, cas.ErrNotFound) {
		t.Fatalf("Get(missing) err = %v, want ErrNotFound", err)
	}

	e1, err := client.CompareAndSwap(ctx, cas.CASRequest{
		Key:   "k1",
		Value: []byte("v1"),
	})
	if err != nil || e1.Version != 1 || !bytes.Equal(e1.Value, []byte("v1")) {
		t.Fatalf("insert k1 = (%+v, %v)", e1, err)
	}

	e2, err := client.CompareAndSwap(ctx, cas.CASRequest{
		Key:             "k1",
		ExpectedVersion: 1,
		Value:           []byte("v2"),
	})
	if err != nil || e2.Version != 2 || !bytes.Equal(e2.Value, []byte("v2")) {
		t.Fatalf("update k1 = (%+v, %v)", e2, err)
	}

	if _, err := client.CompareAndSwap(ctx, cas.CASRequest{
		Key:             "k1",
		ExpectedVersion: 1,
		Value:           []byte("stale"),
	}); !errors.Is(err, cas.ErrCASMismatch) {
		t.Fatalf("stale CAS err = %v, want ErrCASMismatch", err)
	}

	lease, err := client.FenceLease(ctx, cas.FenceRequest{
		Key:   "k1",
		Owner: "proc-test",
		TTL:   10 * time.Second,
	})
	if err != nil || lease.Epoch != 1 {
		t.Fatalf("FenceLease = (%+v, %v)", lease, err)
	}

	if _, err := client.CompareAndSwap(ctx, cas.CASRequest{
		Key:             "k1",
		ExpectedVersion: 2,
		Value:           []byte("unfenced"),
	}); !errors.Is(err, cas.ErrFenced) {
		t.Fatalf("unfenced CAS err = %v, want ErrFenced", err)
	}

	e3, err := client.CompareAndSwap(ctx, cas.CASRequest{
		Key:             "k1",
		ExpectedVersion: 2,
		Value:           []byte("v3"),
		LeaseToken:      lease.Token,
		FenceEpoch:      lease.Epoch,
	})
	if err != nil || e3.Version != 3 || e3.Epoch != lease.Epoch {
		t.Fatalf("fenced CAS = (%+v, %v)", e3, err)
	}

	batch, err := client.BatchGet(ctx, []string{"k1", "absent"})
	if err != nil || len(batch) != 1 || !bytes.Equal(batch["k1"].Value, []byte("v3")) {
		t.Fatalf("BatchGet = (%+v, %v)", batch, err)
	}

	// Graceful SIGTERM shutdown must exit 0.
	if err := proc.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatalf("Signal(SIGTERM): %v", err)
	}
	if err := proc.wait(); err != nil {
		t.Fatalf("casd graceful SIGTERM exit err = %v; stderr:\n%s", err, proc.stderr.String())
	}
}

func TestCasdWALCrashRestartDurability(t *testing.T) {
	binPath := buildCasdBinary(t)
	tmp := t.TempDir()
	walDir := filepath.Join(tmp, "wal-data")
	sockPath := filepath.Join(tmp, "casd.sock")

	// Start process #1 with both Unix socket and TCP listener backed by WAL.
	p1 := startCasdProcess(t, binPath, true, true,
		"-listen", "127.0.0.1:0",
		"-unix", sockPath,
		"-backend", "wal",
		"-wal-dir", walDir,
	)

	c1, err := rpc.Dial("unix", sockPath)
	if err != nil {
		t.Fatalf("rpc.Dial unix p1 err = %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if err := c1.Ping(ctx); err != nil {
		t.Fatalf("p1 Ping err = %v", err)
	}

	// Populate plain, empty, leased, and direct-epoch keys across 4-op CAS.
	if _, err := c1.CompareAndSwap(ctx, cas.CASRequest{Key: "k1", Value: []byte("alpha")}); err != nil {
		t.Fatalf("insert k1: %v", err)
	}
	eK1, err := c1.CompareAndSwap(ctx, cas.CASRequest{Key: "k1", ExpectedVersion: 1, Value: []byte("beta")})
	if err != nil {
		t.Fatalf("update k1: %v", err)
	}
	if _, err := c1.CompareAndSwap(ctx, cas.CASRequest{Key: "empty", Value: []byte{}}); err != nil {
		t.Fatalf("insert empty: %v", err)
	}

	l1, err := c1.FenceLease(ctx, cas.FenceRequest{
		Key:   "leased",
		Owner: "worker-1",
		TTL:   30 * time.Second,
	})
	if err != nil {
		t.Fatalf("FenceLease l1: %v", err)
	}
	if _, err := c1.CompareAndSwap(ctx, cas.CASRequest{
		Key:             "leased",
		ExpectedVersion: 0,
		Value:           []byte("guarded-v1"),
		LeaseToken:      l1.Token,
		FenceEpoch:      l1.Epoch,
	}); err != nil {
		t.Fatalf("insert leased: %v", err)
	}

	if _, err := c1.CompareAndSwap(ctx, cas.CASRequest{
		Key:             "direct",
		ExpectedVersion: 0,
		Value:           []byte("direct-v1"),
		FenceEpoch:      5,
	}); err != nil {
		t.Fatalf("insert direct: %v", err)
	}

	// Verify TCP client against the same p1 process sees the exact same state.
	c1TCP, err := rpc.Dial("tcp", p1.tcpAddr)
	if err != nil {
		t.Fatalf("rpc.Dial tcp p1 err = %v", err)
	}
	batch1, err := c1TCP.BatchGet(ctx, []string{"k1", "empty", "leased", "direct"})
	if err != nil || len(batch1) != 4 {
		t.Fatalf("p1 TCP BatchGet = (%+v, %v)", batch1, err)
	}
	_ = c1TCP.Close()

	// Crash p1 abruptly via SIGKILL (unclean shutdown, leaves stale unix socket too).
	if err := p1.cmd.Process.Kill(); err != nil {
		t.Fatalf("Kill p1: %v", err)
	}
	_ = p1.wait()
	_ = c1.Close()

	// Restart process #2 pointing at the same WAL directory and Unix socket path.
	p2 := startCasdProcess(t, binPath, false, true,
		"-unix", sockPath,
		"-backend", "wal",
		"-wal-dir", walDir,
	)

	c2, err := rpc.Dial("unix", sockPath)
	if err != nil {
		t.Fatalf("rpc.Dial unix p2 err = %v", err)
	}
	defer func() { _ = c2.Close() }()

	if err := c2.Ping(ctx); err != nil {
		t.Fatalf("p2 Ping err = %v", err)
	}

	gotK1, err := c2.Get(ctx, "k1")
	if err != nil || gotK1.Version != 2 || !bytes.Equal(gotK1.Value, []byte("beta")) || !gotK1.UpdatedAt.Equal(eK1.UpdatedAt) {
		t.Fatalf("after restart Get(k1) = (%+v, %v), want v2 beta UpdatedAt=%v", gotK1, err, eK1.UpdatedAt)
	}

	gotEmpty, err := c2.Get(ctx, "empty")
	if err != nil || gotEmpty.Version != 1 || gotEmpty.Value == nil || len(gotEmpty.Value) != 0 {
		t.Fatalf("after restart Get(empty) = (%+v, %v), want non-nil empty v1", gotEmpty, err)
	}

	batch2, err := c2.BatchGet(ctx, []string{"k1", "empty", "leased", "direct", "missing"})
	if err != nil || len(batch2) != 4 {
		t.Fatalf("after restart BatchGet = (%+v, %v), want 4 entries", batch2, err)
	}

	// Leased key preserves epoch, rejects unfenced and bogus tokens, and allows active lease.
	gotLeased, err := c2.Get(ctx, "leased")
	if err != nil || gotLeased.Version != 1 || gotLeased.Epoch != l1.Epoch || !bytes.Equal(gotLeased.Value, []byte("guarded-v1")) {
		t.Fatalf("after restart Get(leased) = (%+v, %v)", gotLeased, err)
	}
	if _, err := c2.CompareAndSwap(ctx, cas.CASRequest{
		Key:             "leased",
		ExpectedVersion: 1,
		Value:           []byte("unfenced"),
	}); !errors.Is(err, cas.ErrFenced) {
		t.Fatalf("after restart unfenced CAS err = %v, want ErrFenced", err)
	}
	if _, err := c2.CompareAndSwap(ctx, cas.CASRequest{
		Key:             "leased",
		ExpectedVersion: 1,
		Value:           []byte("bad-tok"),
		LeaseToken:      "wrong",
		FenceEpoch:      l1.Epoch,
	}); !errors.Is(err, cas.ErrInvalidLease) {
		t.Fatalf("after restart wrong token CAS err = %v, want ErrInvalidLease", err)
	}
	if _, err := c2.CompareAndSwap(ctx, cas.CASRequest{
		Key:             "leased",
		ExpectedVersion: 1,
		Value:           []byte("guarded-v2"),
		LeaseToken:      l1.Token,
		FenceEpoch:      l1.Epoch,
	}); err != nil {
		t.Fatalf("after restart valid l1 CAS err = %v", err)
	}

	l2, err := c2.FenceLease(ctx, cas.FenceRequest{
		Key:   "leased",
		Owner: "worker-2",
		TTL:   30 * time.Second,
	})
	if err != nil || l2.Epoch <= l1.Epoch {
		t.Fatalf("after restart FenceLease l2 = (%+v, %v)", l2, err)
	}
	if _, err := c2.CompareAndSwap(ctx, cas.CASRequest{
		Key:             "leased",
		ExpectedVersion: 2,
		Value:           []byte("stale-l1"),
		LeaseToken:      l1.Token,
		FenceEpoch:      l1.Epoch,
	}); !errors.Is(err, cas.ErrFenced) {
		t.Fatalf("stale l1 after re-fence err = %v, want ErrFenced", err)
	}

	// Direct epoch key enforces epoch 5 across process restart.
	if _, err := c2.CompareAndSwap(ctx, cas.CASRequest{
		Key:             "direct",
		ExpectedVersion: 1,
		Value:           []byte("stale-direct"),
		FenceEpoch:      4,
	}); !errors.Is(err, cas.ErrFenced) {
		t.Fatalf("after restart stale direct CAS err = %v, want ErrFenced", err)
	}
	if eDirect2, err := c2.CompareAndSwap(ctx, cas.CASRequest{
		Key:             "direct",
		ExpectedVersion: 1,
		Value:           []byte("direct-v2"),
		FenceEpoch:      6,
	}); err != nil || eDirect2.Version != 2 || eDirect2.Epoch != 6 {
		t.Fatalf("after restart valid direct CAS = (%+v, %v)", eDirect2, err)
	}

	// Graceful SIGINT shutdown cleans up socket and exits 0.
	if err := p2.cmd.Process.Signal(syscall.SIGINT); err != nil {
		t.Fatalf("Signal(SIGINT): %v", err)
	}
	if err := p2.wait(); err != nil {
		t.Fatalf("casd graceful SIGINT exit err = %v; stderr:\n%s", err, p2.stderr.String())
	}
	if _, err := os.Stat(sockPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected unix socket %q removed after graceful shutdown, stat err = %v", sockPath, err)
	}
}

func TestCasdInvalidArgs(t *testing.T) {
	binPath := buildCasdBinary(t)

	cases := []struct {
		name string
		args []string
	}{
		{name: "no_listener", args: []string{"-backend", "mem"}},
		{name: "wal_missing_dir", args: []string{"-listen", "127.0.0.1:0", "-backend", "wal"}},
		{name: "pg_missing_addr", args: []string{"-listen", "127.0.0.1:0", "-backend", "pg"}},
		{name: "pg_invalid_sslmode", args: []string{"-listen", "127.0.0.1:0", "-backend", "pg", "-pg-addr", "127.0.0.1:5432", "-pg-sslmode", "bogus"}},
		{name: "unsupported_backend", args: []string{"-listen", "127.0.0.1:0", "-backend", "sqlite"}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cmd := exec.Command(binPath, tc.args...)
			cmd.Env = os.Environ()
			out, err := cmd.CombinedOutput()
			if err == nil {
				t.Fatalf("expected error for args %v, exited 0 (output: %s)", tc.args, string(out))
			}
		})
	}
}

func TestCasdPGBackendIntegration(t *testing.T) {
	binPath := buildCasdBinary(t)
	pgSrv := startFakePGCASServer(t, fakePGConfig{
		user:                "casuser",
		password:            "s3cr3t",
		database:            "casdb",
		requireEnsureSchema: true,
	})

	// Without -pg-ensure-schema on a fresh DB, table does not exist yet so Get fails with PG 42P01.
	noSchemaProc := startCasdProcess(t, binPath, true, false,
		"-listen", "127.0.0.1:0",
		"-backend", "pg",
		"-pg-addr", pgSrv.Addr(),
		"-pg-user", "casuser",
		"-pg-password", "s3cr3t",
		"-pg-database", "casdb",
		"-pg-table", "public.custom_cas",
		"-pg-sslmode", "disable",
	)
	noSchemaClient, err := rpc.Dial("tcp", noSchemaProc.tcpAddr)
	if err != nil {
		t.Fatalf("rpc.Dial noSchemaProc: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if _, err := noSchemaClient.Get(ctx, "k1"); err == nil {
		_ = noSchemaClient.Close()
		t.Fatalf("expected Get to fail when table missing and -pg-ensure-schema=false")
	}
	_ = noSchemaClient.Close()
	if err := noSchemaProc.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatalf("Signal noSchemaProc: %v", err)
	}
	if err := noSchemaProc.wait(); err != nil {
		t.Fatalf("noSchemaProc graceful exit err = %v; stderr:\n%s", err, noSchemaProc.stderr.String())
	}
	pgSrv.waitTerminates(t, 1, 2*time.Second)

	// Start casd with -pg-ensure-schema and -pg-sslmode=prefer (falls back to plaintext).
	p1 := startCasdProcess(t, binPath, true, false,
		"-listen", "127.0.0.1:0",
		"-backend", "pg",
		"-pg-addr", pgSrv.Addr(),
		"-pg-user", "casuser",
		"-pg-password", "s3cr3t",
		"-pg-database", "casdb",
		"-pg-table", "public.custom_cas",
		"-pg-sslmode", "prefer",
		"-pg-ensure-schema",
	)
	if !pgSrv.HasTable("public.custom_cas") {
		t.Fatalf("expected -pg-ensure-schema to create table public.custom_cas")
	}

	c1, err := rpc.Dial("tcp", p1.tcpAddr)
	if err != nil {
		t.Fatalf("rpc.Dial p1: %v", err)
	}
	if err := c1.Ping(ctx); err != nil {
		_ = c1.Close()
		t.Fatalf("p1 Ping err = %v", err)
	}

	if _, err := c1.Get(ctx, "missing"); !errors.Is(err, cas.ErrNotFound) {
		_ = c1.Close()
		t.Fatalf("Get(missing) err = %v, want ErrNotFound", err)
	}
	e1, err := c1.CompareAndSwap(ctx, cas.CASRequest{Key: "pgk1", Value: []byte("v1")})
	if err != nil || e1.Version != 1 || !bytes.Equal(e1.Value, []byte("v1")) {
		_ = c1.Close()
		t.Fatalf("insert pgk1 = (%+v, %v)", e1, err)
	}
	if _, err := c1.CompareAndSwap(ctx, cas.CASRequest{Key: "pgk1", ExpectedVersion: 99, Value: []byte("bad")}); !errors.Is(err, cas.ErrCASMismatch) {
		_ = c1.Close()
		t.Fatalf("stale CAS err = %v, want ErrCASMismatch", err)
	}

	lease, err := c1.FenceLease(ctx, cas.FenceRequest{Key: "pgk1", Owner: "casd-pg", TTL: 30 * time.Second})
	if err != nil || lease.Epoch != 1 {
		_ = c1.Close()
		t.Fatalf("FenceLease = (%+v, %v)", lease, err)
	}
	if _, err := c1.CompareAndSwap(ctx, cas.CASRequest{Key: "pgk1", ExpectedVersion: 1, Value: []byte("unfenced")}); !errors.Is(err, cas.ErrFenced) {
		_ = c1.Close()
		t.Fatalf("unfenced CAS err = %v, want ErrFenced", err)
	}
	e2, err := c1.CompareAndSwap(ctx, cas.CASRequest{
		Key:             "pgk1",
		ExpectedVersion: 1,
		Value:           []byte("v2"),
		LeaseToken:      lease.Token,
		FenceEpoch:      lease.Epoch,
	})
	if err != nil || e2.Version != 2 || e2.Epoch != lease.Epoch || !bytes.Equal(e2.Value, []byte("v2")) {
		_ = c1.Close()
		t.Fatalf("fenced CAS = (%+v, %v)", e2, err)
	}

	_ = c1.Close()
	if err := p1.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatalf("Signal p1: %v", err)
	}
	if err := p1.wait(); err != nil {
		t.Fatalf("p1 graceful exit err = %v; stderr:\n%s", err, p1.stderr.String())
	}
	pgSrv.waitTerminates(t, 2, 2*time.Second)

	// Restart a fresh casd process against the same PG table and confirm state persists.
	p2 := startCasdProcess(t, binPath, true, false,
		"-listen", "127.0.0.1:0",
		"-backend", "pg",
		"-pg-addr", pgSrv.Addr(),
		"-pg-user", "casuser",
		"-pg-password", "s3cr3t",
		"-pg-database", "casdb",
		"-pg-table", "public.custom_cas",
		"-pg-sslmode", "disable",
	)
	c2, err := rpc.Dial("tcp", p2.tcpAddr)
	if err != nil {
		t.Fatalf("rpc.Dial p2: %v", err)
	}
	defer func() { _ = c2.Close() }()

	batch, err := c2.BatchGet(ctx, []string{"pgk1", "missing"})
	if err != nil || len(batch) != 1 || batch["pgk1"].Version != 2 || !bytes.Equal(batch["pgk1"].Value, []byte("v2")) {
		t.Fatalf("p2 BatchGet = (%+v, %v)", batch, err)
	}

	if err := p2.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatalf("Signal p2: %v", err)
	}
	if err := p2.wait(); err != nil {
		t.Fatalf("p2 graceful exit err = %v; stderr:\n%s", err, p2.stderr.String())
	}
}
