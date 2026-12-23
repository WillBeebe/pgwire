package driver

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"database/sql/driver"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/WillBeebe/pgwire/auth"
	"github.com/WillBeebe/pgwire/oids"
	"github.com/WillBeebe/pgwire/wire"
)

// --- DSN Parsing Tests ---

func TestParseDSN(t *testing.T) {
	t.Parallel()

	t.Run("postgres_url", func(t *testing.T) {
		t.Parallel()
		cfg, err := ParseDSN("postgres://alice:p%40ss%3A123@db.internal:5433/appdb?sslmode=verify-full&connect_timeout=7&application_name=worker1&sslservername=pg.example.com")
		if err != nil {
			t.Fatalf("ParseDSN error: %v", err)
		}
		if cfg.User != "alice" || cfg.Password != "p@ss:123" {
			t.Fatalf("unexpected credentials: user=%q pass=%q", cfg.User, cfg.Password)
		}
		if cfg.Host != "db.internal" || cfg.Port != "5433" || cfg.Database != "appdb" {
			t.Fatalf("unexpected target: host=%q port=%q db=%q", cfg.Host, cfg.Port, cfg.Database)
		}
		if cfg.SSLMode != auth.SSLVerifyFull || cfg.SSLServerName != "pg.example.com" {
			t.Fatalf("unexpected TLS settings: mode=%q servername=%q", cfg.SSLMode, cfg.SSLServerName)
		}
		if cfg.ConnectTimeout != 7*time.Second {
			t.Fatalf("ConnectTimeout = %v, want 7s", cfg.ConnectTimeout)
		}
		if cfg.StartupParams["application_name"] != "worker1" {
			t.Fatalf("StartupParams = %v, want application_name=worker1", cfg.StartupParams)
		}
	})

	t.Run("postgresql_ipv6_url", func(t *testing.T) {
		t.Parallel()
		cfg, err := ParseDSN("postgresql://bob@[::1]:15432/metrics?sslmode=disable")
		if err != nil {
			t.Fatalf("ParseDSN error: %v", err)
		}
		if cfg.Host != "::1" || cfg.Port != "15432" || cfg.User != "bob" || cfg.Database != "metrics" || cfg.SSLMode != auth.SSLDisable {
			t.Fatalf("unexpected config: %+v", cfg)
		}
	})

	t.Run("key_value_quoted_and_escaped", func(t *testing.T) {
		t.Parallel()
		cfg, err := ParseDSN(`host=127.0.0.1 port = 5434 user=carol password='p@ss\' word \\end' dbname=ledger sslmode=require connect_timeout=250ms search_path=public`)
		if err != nil {
			t.Fatalf("ParseDSN error: %v", err)
		}
		if cfg.Host != "127.0.0.1" || cfg.Port != "5434" || cfg.User != "carol" || cfg.Database != "ledger" {
			t.Fatalf("unexpected target: %+v", cfg)
		}
		if cfg.Password != `p@ss' word \end` {
			t.Fatalf("Password = %q, want %q", cfg.Password, `p@ss' word \end`)
		}
		if cfg.SSLMode != auth.SSLRequire || cfg.ConnectTimeout != 250*time.Millisecond {
			t.Fatalf("unexpected options: sslmode=%q timeout=%v", cfg.SSLMode, cfg.ConnectTimeout)
		}
		if cfg.StartupParams["search_path"] != "public" {
			t.Fatalf("StartupParams = %v", cfg.StartupParams)
		}
	})

	t.Run("key_value_utf8_continuation_bytes_0x85_0xA0", func(t *testing.T) {
		t.Parallel()
		// 'Å' encodes as 0xC3 0x85 (U+0085 byte) and 'à' as 0xC3 0xA0 (U+00A0 byte).
		cfg, err := ParseDSN("host=localhost user=Åke")
		if err != nil {
			t.Fatalf("ParseDSN(Åke) error: %v", err)
		}
		if cfg.User != "Åke" {
			t.Fatalf("User = %q, want %q", cfg.User, "Åke")
		}

		cfg, err = ParseDSN("host=localhost dbname=café_à")
		if err != nil {
			t.Fatalf("ParseDSN(café_à) error: %v", err)
		}
		if cfg.Database != "café_à" {
			t.Fatalf("Database = %q, want %q", cfg.Database, "café_à")
		}

		cfg, err = ParseDSN("host=localhost\tuser=Åke\ndbname=café_à\vpassword=p\u00a0ss\fport=5433\rapplication_name='Åke café_à'")
		if err != nil {
			t.Fatalf("ParseDSN(multi-whitespace UTF-8) error: %v", err)
		}
		if cfg.User != "Åke" || cfg.Database != "café_à" || cfg.Password != "p\u00a0ss" || cfg.Port != "5433" || cfg.StartupParams["application_name"] != "Åke café_à" {
			t.Fatalf("unexpected UTF-8 config: %+v", cfg)
		}

		cfg, err = ParseDSN("host=localhost user=foo\u00a0")
		if err != nil {
			t.Fatalf("ParseDSN(trailing NBSP) error: %v", err)
		}
		if cfg.User != "foo\u00a0" {
			t.Fatalf("User = %q, want %q", cfg.User, "foo\u00a0")
		}
	})

	t.Run("empty_defaults", func(t *testing.T) {
		t.Parallel()
		cfg, err := ParseDSN("")
		if err != nil {
			t.Fatalf("ParseDSN error: %v", err)
		}
		if cfg.Host != "localhost" || cfg.Port != "5432" || cfg.User != "postgres" || cfg.SSLMode != auth.SSLPrefer {
			t.Fatalf("unexpected defaults: %+v", cfg)
		}
	})

	t.Run("invalid_dsns", func(t *testing.T) {
		t.Parallel()
		badDSNs := []string{
			"postgres://localhost:99999/db",
			"host=localhost port=abc",
			"host=localhost sslmode=bogus",
			"host=localhost password='unterminated",
			"host_without_equals",
			"host=localhost sslcert=/tmp/c.pem",
			"host=localhost connect_timeout=-5",
		}
		for _, dsn := range badDSNs {
			if _, err := ParseDSN(dsn); !errors.Is(err, ErrInvalidDSN) {
				t.Fatalf("ParseDSN(%q) err = %v, want ErrInvalidDSN", dsn, err)
			}
		}
	})
}

// --- Test PKI & In-Process Mock PG Wire v3 Server ---

type mockPKI struct {
	caPEM       []byte
	caPool      *x509.CertPool
	serverCert  tls.Certificate
	untrusted   tls.Certificate
	caCertPath  string
}

func newMockPKI(t *testing.T, dnsName string) *mockPKI {
	t.Helper()

	makeCA := func(cn string) (*x509.Certificate, *ecdsa.PrivateKey, []byte, *x509.CertPool) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("GenerateKey CA: %v", err)
		}
		tmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(1),
			Subject:               pkix.Name{CommonName: cn},
			NotBefore:             time.Now().Add(-time.Hour),
			NotAfter:              time.Now().Add(24 * time.Hour),
			KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
			BasicConstraintsValid: true,
			IsCA:                  true,
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
		if err != nil {
			t.Fatalf("CreateCertificate CA: %v", err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatalf("ParseCertificate CA: %v", err)
		}
		pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		pool := x509.NewCertPool()
		pool.AddCert(cert)
		return cert, key, pemBytes, pool
	}

	makeLeaf := func(caCert *x509.Certificate, caKey *ecdsa.PrivateKey, san string) tls.Certificate {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("GenerateKey leaf: %v", err)
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(2),
			Subject:      pkix.Name{CommonName: san},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(24 * time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			DNSNames:     []string{san},
			IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &key.PublicKey, caKey)
		if err != nil {
			t.Fatalf("CreateCertificate leaf: %v", err)
		}
		return tls.Certificate{
			Certificate: [][]byte{der, caCert.Raw},
			PrivateKey:  key,
		}
	}

	caCert, caKey, caPEM, caPool := makeCA("pgwire-driver-test-ca")
	badCA, badKey, _, _ := makeCA("pgwire-untrusted-ca")

	caFile := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(caFile, caPEM, 0o600); err != nil {
		t.Fatalf("write ca.pem: %v", err)
	}

	return &mockPKI{
		caPEM:      caPEM,
		caPool:     caPool,
		serverCert: makeLeaf(caCert, caKey, dnsName),
		untrusted:  makeLeaf(badCA, badKey, dnsName),
		caCertPath: caFile,
	}
}

type mockRow struct {
	id4    *int32
	big8   *int64
	name   *string
	data   []byte // nil = SQL NULL, non-nil empty []byte{} = empty bytea
	active *bool
}

type mockPrepared struct {
	query     string
	paramOIDs []uint32
	fields    []wire.FieldDescription
}

type mockPortal struct {
	stmt   mockPrepared
	params [][]byte
}

type mockPGConfig struct {
	authMode        int32 // wire.AuthOK, wire.AuthCleartextPassword, wire.AuthMD5Password, wire.AuthSASL
	user            string
	password        string
	tlsConfig       *tls.Config
	tamperSCRAM     bool
	slowQueryDelay  time.Duration
	dropMidQueryEOF bool
}

type mockPGServer struct {
	t        *testing.T
	cfg      mockPGConfig
	listener net.Listener
	addr     string
	host     string
	port     string

	mu            sync.Mutex
	rows          []mockRow
	startups      []map[string]string
	simpleCount   atomic.Int64
	extendedCount atomic.Int64
	parseCount    atomic.Int64
	bindCount     atomic.Int64
	execCount     atomic.Int64
	syncCount     atomic.Int64
	closeCount    atomic.Int64
	lastBindRaw   [][]byte
	lastParseOIDs []uint32
	lastBeginSQL  string

	wg     sync.WaitGroup
	closed atomic.Bool
}

func startMockPGServer(t *testing.T, cfg mockPGConfig) *mockPGServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	host, port, _ := net.SplitHostPort(ln.Addr().String())
	s := &mockPGServer{
		t:        t,
		cfg:      cfg,
		listener: ln,
		addr:     ln.Addr().String(),
		host:     host,
		port:     port,
	}
	s.wg.Add(1)
	go s.acceptLoop()
	t.Cleanup(func() { s.Close() })
	return s
}

func (s *mockPGServer) Close() {
	if s.closed.CompareAndSwap(false, true) {
		_ = s.listener.Close()
		s.wg.Wait()
	}
}

func (s *mockPGServer) acceptLoop() {
	defer s.wg.Done()
	for {
		c, err := s.listener.Accept()
		if err != nil {
			return
		}
		s.wg.Add(1)
		go func(nc net.Conn) {
			defer s.wg.Done()
			s.serveConn(nc)
		}(c)
	}
}

func (s *mockPGServer) serveConn(rawConn net.Conn) {
	conn := rawConn
	defer func() { _ = conn.Close() }()

	r := wire.NewReader(conn)
	w := wire.NewWriter(conn)

	// Startup / optional SSLRequest loop.
	var startup *wire.StartupMessage
	for {
		msg, err := r.ReadStartup()
		if err != nil {
			return
		}
		switch m := msg.(type) {
		case *wire.SSLRequest:
			if s.cfg.tlsConfig != nil {
				if err := wire.WriteSSLResponse(conn, true); err != nil {
					return
				}
				tlsConn := tls.Server(conn, s.cfg.tlsConfig)
				if err := tlsConn.Handshake(); err != nil {
					return
				}
				conn = tlsConn
				r = wire.NewReader(conn)
				w = wire.NewWriter(conn)
			} else {
				if err := wire.WriteSSLResponse(conn, false); err != nil {
					return
				}
			}
		case *wire.StartupMessage:
			startup = m
			s.mu.Lock()
			s.startups = append(s.startups, m.Parameters)
			s.mu.Unlock()
		default:
			return
		}
		if startup != nil {
			break
		}
	}

	if !s.authenticate(r, w, startup.Parameters["user"]) {
		return
	}

	if err := w.WriteBackend(
		&wire.ParameterStatus{Name: "server_version", Value: "16.2"},
		&wire.ParameterStatus{Name: "client_encoding", Value: "UTF8"},
		&wire.BackendKeyData{PID: 4242, SecretKey: 9999},
		&wire.ReadyForQuery{TxStatus: wire.TxIdle},
	); err != nil {
		return
	}

	s.commandLoop(r, w)
}

func (s *mockPGServer) authenticate(r *wire.Reader, w *wire.Writer, username string) bool {
	if s.cfg.user != "" && username != s.cfg.user {
		_ = w.WriteBackend(&wire.PGError{
			Severity: "FATAL",
			Code:     "28P01",
			Message:  fmt.Sprintf("password authentication failed for user %q", username),
		})
		return false
	}

	switch s.cfg.authMode {
	case wire.AuthOK:
		return w.WriteBackend(&wire.AuthenticationOk{}) == nil

	case wire.AuthCleartextPassword:
		if err := w.WriteBackend(&wire.AuthenticationCleartextPassword{}); err != nil {
			return false
		}
		r.SetAuthMode(wire.AuthModePassword)
		msg, err := r.ReadFrontend()
		if err != nil {
			return false
		}
		pw, ok := msg.(*wire.PasswordMessage)
		if !ok || pw.Password != s.cfg.password {
			_ = w.WriteBackend(&wire.PGError{
				Severity: "FATAL",
				Code:     "28P01",
				Message:  "cleartext password authentication failed",
			})
			return false
		}
		return w.WriteBackend(&wire.AuthenticationOk{}) == nil

	case wire.AuthMD5Password:
		salt := [4]byte{0x12, 0x34, 0x56, 0x78}
		if err := w.WriteBackend(&wire.AuthenticationMD5Password{Salt: salt}); err != nil {
			return false
		}
		r.SetAuthMode(wire.AuthModePassword)
		msg, err := r.ReadFrontend()
		if err != nil {
			return false
		}
		pw, ok := msg.(*wire.PasswordMessage)
		want := auth.MD5Password(username, s.cfg.password, salt)
		if !ok || subtle.ConstantTimeCompare([]byte(pw.Password), []byte(want)) != 1 {
			_ = w.WriteBackend(&wire.PGError{
				Severity: "FATAL",
				Code:     "28P01",
				Message:  "md5 password authentication failed",
			})
			return false
		}
		return w.WriteBackend(&wire.AuthenticationOk{}) == nil

	case wire.AuthSASL:
		return s.authenticateSCRAM(r, w, username)

	default:
		return false
	}
}

func (s *mockPGServer) authenticateSCRAM(r *wire.Reader, w *wire.Writer, username string) bool {
	if err := w.WriteBackend(&wire.AuthenticationSASL{
		Mechanisms: []string{auth.MechanismSCRAMSHA256},
	}); err != nil {
		return false
	}

	r.SetAuthMode(wire.AuthModeSASLInitial)
	msg, err := r.ReadFrontend()
	if err != nil {
		return false
	}
	initResp, ok := msg.(*wire.SASLInitialResponse)
	if !ok || initResp.Mechanism != auth.MechanismSCRAMSHA256 {
		return false
	}

	clientFirst := string(initResp.Data)
	if !strings.HasPrefix(clientFirst, "n,,") {
		return false
	}
	clientFirstBare := strings.TrimPrefix(clientFirst, "n,,")
	cfAttrs := parseAttrs(clientFirstBare)
	wantEscaped, err := auth.EscapeSASLName(username)
	if err != nil || cfAttrs["n"] != wantEscaped {
		_ = w.WriteBackend(&wire.PGError{Severity: "FATAL", Code: "28P01", Message: "invalid SASL user"})
		return false
	}

	salt := make([]byte, 16)
	_, _ = rand.Read(salt)
	const iter = 4096
	preppedPass, err := auth.SASLPrep(s.cfg.password)
	if err != nil {
		return false
	}
	salted, err := auth.PBKDF2SHA256([]byte(preppedPass), salt, iter, sha256.Size)
	if err != nil {
		return false
	}
	clientKey := hmacSum(salted, []byte("Client Key"))
	storedKey := sha256.Sum256(clientKey)
	serverKey := hmacSum(salted, []byte("Server Key"))

	srvNonceRaw := make([]byte, 12)
	_, _ = rand.Read(srvNonceRaw)
	combinedNonce := cfAttrs["r"] + base64.StdEncoding.EncodeToString(srvNonceRaw)
	serverFirst := "r=" + combinedNonce + ",s=" + base64.StdEncoding.EncodeToString(salt) + ",i=" + strconv.Itoa(iter)

	if err := w.WriteBackend(&wire.AuthenticationSASLContinue{Data: []byte(serverFirst)}); err != nil {
		return false
	}

	r.SetAuthMode(wire.AuthModeSASL)
	msg, err = r.ReadFrontend()
	if err != nil {
		return false
	}
	saslResp, ok := msg.(*wire.SASLResponse)
	if !ok {
		return false
	}
	clientFinal := string(saslResp.Data)
	idx := strings.LastIndex(clientFinal, ",p=")
	if idx < 0 {
		return false
	}
	clientFinalWithoutProof := clientFinal[:idx]
	cFinAttrs := parseAttrs(clientFinal)
	proof, err := base64.StdEncoding.DecodeString(cFinAttrs["p"])
	if err != nil || cFinAttrs["r"] != combinedNonce || cFinAttrs["c"] != "biws" {
		_ = w.WriteBackend(&wire.PGError{Severity: "FATAL", Code: "28P01", Message: "invalid SASL final"})
		return false
	}

	authMessage := clientFirstBare + "," + serverFirst + "," + clientFinalWithoutProof
	clientSig := hmacSum(storedKey[:], []byte(authMessage))
	if len(proof) != len(clientSig) {
		_ = w.WriteBackend(&wire.PGError{Severity: "FATAL", Code: "28P01", Message: "invalid SCRAM proof length"})
		return false
	}
	recovered := make([]byte, len(proof))
	for i := range proof {
		recovered[i] = proof[i] ^ clientSig[i]
	}
	recoveredStored := sha256.Sum256(recovered)
	if subtle.ConstantTimeCompare(recoveredStored[:], storedKey[:]) != 1 {
		_ = w.WriteBackend(&wire.PGError{
			Severity: "FATAL",
			Code:     "28P01",
			Message:  "SCRAM password authentication failed",
		})
		return false
	}

	serverSig := hmacSum(serverKey, []byte(authMessage))
	if s.cfg.tamperSCRAM {
		serverSig[0] ^= 0xff
	}
	serverFinal := "v=" + base64.StdEncoding.EncodeToString(serverSig)
	return w.WriteBackend(
		&wire.AuthenticationSASLFinal{Data: []byte(serverFinal)},
		&wire.AuthenticationOk{},
	) == nil
}

func parseAttrs(s string) map[string]string {
	m := make(map[string]string)
	for _, p := range strings.Split(s, ",") {
		if k, v, ok := strings.Cut(p, "="); ok {
			m[k] = v
		}
	}
	return m
}

func hmacSum(key, data []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write(data)
	return m.Sum(nil)
}

type connTxState struct {
	status   byte
	snapshot []mockRow
	staged   []mockRow
}

func (s *mockPGServer) commandLoop(r *wire.Reader, w *wire.Writer) {
	tx := &connTxState{status: wire.TxIdle}
	stmts := make(map[string]mockPrepared)
	portals := make(map[string]mockPortal)
	skipUntilSync := false

	for {
		msg, err := r.ReadFrontend()
		if err != nil {
			return
		}

		if skipUntilSync {
			if _, ok := msg.(*wire.Sync); !ok {
				continue
			}
			skipUntilSync = false
			if err := w.WriteBackend(&wire.ReadyForQuery{TxStatus: tx.status}); err != nil {
				return
			}
			continue
		}

		switch m := msg.(type) {
		case *wire.Terminate:
			return

		case *wire.Query:
			s.simpleCount.Add(1)
			if !s.handleSimpleQuery(w, tx, m.Query) {
				return
			}

		case *wire.Parse:
			s.extendedCount.Add(1)
			s.parseCount.Add(1)
			s.mu.Lock()
			s.lastParseOIDs = slices.Clone(m.ParameterOIDs)
			s.mu.Unlock()

			if tx.status == wire.TxFailed {
				_ = w.WriteBackend(&wire.PGError{
					Severity: "ERROR",
					Code:     "25P02",
					Message:  "current transaction is aborted, commands ignored until end of transaction block",
				})
				skipUntilSync = true
				continue
			}
			prep, pgErr := s.prepareQuery(m.Query, m.ParameterOIDs)
			if pgErr != nil {
				if tx.status == wire.TxInTransaction {
					tx.status = wire.TxFailed
				}
				_ = w.WriteBackend(pgErr)
				skipUntilSync = true
				continue
			}
			stmts[m.Name] = prep
			if err := w.WriteBackend(&wire.ParseComplete{}); err != nil {
				return
			}

		case *wire.Describe:
			switch m.ObjectType {
			case wire.ObjectStatement:
				prep, ok := stmts[m.Name]
				if !ok {
					_ = w.WriteBackend(&wire.PGError{Severity: "ERROR", Code: "26000", Message: "prepared statement does not exist"})
					skipUntilSync = true
					continue
				}
				var msgs []wire.BackendMessage
				msgs = append(msgs, &wire.ParameterDescription{ParameterOIDs: prep.paramOIDs})
				if len(prep.fields) > 0 {
					msgs = append(msgs, &wire.RowDescription{Fields: prep.fields})
				} else {
					msgs = append(msgs, &wire.NoData{})
				}
				if err := w.WriteBackend(msgs...); err != nil {
					return
				}
			case wire.ObjectPortal:
				p, ok := portals[m.Name]
				if !ok {
					_ = w.WriteBackend(&wire.PGError{Severity: "ERROR", Code: "34000", Message: "portal does not exist"})
					skipUntilSync = true
					continue
				}
				if len(p.stmt.fields) > 0 {
					if err := w.WriteBackend(&wire.RowDescription{Fields: p.stmt.fields}); err != nil {
						return
					}
				} else {
					if err := w.WriteBackend(&wire.NoData{}); err != nil {
						return
					}
				}
			}

		case *wire.Bind:
			s.bindCount.Add(1)
			s.mu.Lock()
			s.lastBindRaw = cloneByteSlices(m.Parameters)
			s.mu.Unlock()

			prep, ok := stmts[m.PreparedStatement]
			if !ok {
				_ = w.WriteBackend(&wire.PGError{Severity: "ERROR", Code: "26000", Message: "prepared statement does not exist"})
				skipUntilSync = true
				continue
			}
			portals[m.DestinationPortal] = mockPortal{
				stmt:   prep,
				params: m.Parameters,
			}
			if err := w.WriteBackend(&wire.BindComplete{}); err != nil {
				return
			}

		case *wire.Execute:
			s.execCount.Add(1)
			p, ok := portals[m.Portal]
			if !ok {
				_ = w.WriteBackend(&wire.PGError{Severity: "ERROR", Code: "34000", Message: "portal does not exist"})
				skipUntilSync = true
				continue
			}
			if !s.executeStatement(w, tx, p.stmt.query, p.params, false) {
				return
			}
			// If executeStatement returned false on SQL error inside execute? Wait:
			// executeStatement returns false ONLY on fatal transport/drop error!

		case *wire.Close:
			s.closeCount.Add(1)
			switch m.ObjectType {
			case wire.ObjectStatement:
				delete(stmts, m.Name)
			case wire.ObjectPortal:
				delete(portals, m.Name)
			}
			if err := w.WriteBackend(&wire.CloseComplete{}); err != nil {
				return
			}

		case *wire.Sync:
			s.syncCount.Add(1)
			if err := w.WriteBackend(&wire.ReadyForQuery{TxStatus: tx.status}); err != nil {
				return
			}

		case *wire.Flush:
		}
	}
}

func cloneByteSlices(in [][]byte) [][]byte {
	out := make([][]byte, len(in))
	for i, b := range in {
		if b == nil {
			out[i] = nil
			continue
		}
		cp := make([]byte, len(b))
		copy(cp, b)
		out[i] = cp
	}
	return out
}

func (s *mockPGServer) prepareQuery(q string, clientOIDs []uint32) (mockPrepared, *wire.PGError) {
	upper := strings.ToUpper(strings.TrimSpace(q))
	switch {
	case strings.Contains(upper, "SYNTAX ERROR"):
		return mockPrepared{}, &wire.PGError{
			Severity: "ERROR",
			Code:     "42601",
			Message:  `syntax error at or near "SYNTAX"`,
		}
	case strings.HasPrefix(upper, "INSERT INTO ITEMS"):
		oidsList := clientOIDs
		if len(oidsList) == 0 {
			oidsList = []uint32{uint32(oids.Int4), uint32(oids.Int8), uint32(oids.Text), uint32(oids.Bytea), uint32(oids.Bool)}
		}
		return mockPrepared{query: q, paramOIDs: oidsList}, nil
	case strings.HasPrefix(upper, "UPDATE ITEMS"):
		return mockPrepared{query: q, paramOIDs: []uint32{uint32(oids.Text), uint32(oids.Int4)}}, nil
	case strings.HasPrefix(upper, "DELETE FROM ITEMS"):
		return mockPrepared{query: q, paramOIDs: []uint32{uint32(oids.Int4)}}, nil
	case strings.HasPrefix(upper, "SELECT ID4, BIG8, NAME, DATA, ACTIVE FROM ITEMS WHERE ID4"):
		return mockPrepared{
			query:     q,
			paramOIDs: []uint32{uint32(oids.Int4)},
			fields:    itemsFields(wire.FormatText),
		}, nil
	case strings.HasPrefix(upper, "SELECT ECHO"):
		oidsList := clientOIDs
		if len(oidsList) == 0 {
			oidsList = []uint32{uint32(oids.Int4), uint32(oids.Int8), uint32(oids.Text), uint32(oids.Bytea), uint32(oids.Bool)}
		}
		return mockPrepared{
			query:     q,
			paramOIDs: oidsList,
			fields: []wire.FieldDescription{
				{Name: "c_int4", TypeOID: uint32(oids.Int4), TypeSize: 4, Format: wire.FormatText},
				{Name: "c_int8", TypeOID: uint32(oids.Int8), TypeSize: 8, Format: wire.FormatText},
				{Name: "c_text", TypeOID: uint32(oids.Text), TypeSize: -1, Format: wire.FormatText},
				{Name: "c_bytea", TypeOID: uint32(oids.Bytea), TypeSize: -1, Format: wire.FormatText},
				{Name: "c_bool", TypeOID: uint32(oids.Bool), TypeSize: 1, Format: wire.FormatText},
			},
		}, nil
	default:
		return mockPrepared{query: q, paramOIDs: clientOIDs}, nil
	}
}

func itemsFields(format int16) []wire.FieldDescription {
	return []wire.FieldDescription{
		{Name: "id4", TypeOID: uint32(oids.Int4), TypeSize: 4, TypeModifier: -1, Format: format},
		{Name: "big8", TypeOID: uint32(oids.Int8), TypeSize: 8, TypeModifier: -1, Format: format},
		{Name: "name", TypeOID: uint32(oids.Text), TypeSize: -1, TypeModifier: -1, Format: format},
		{Name: "data", TypeOID: uint32(oids.Bytea), TypeSize: -1, TypeModifier: -1, Format: format},
		{Name: "active", TypeOID: uint32(oids.Bool), TypeSize: 1, TypeModifier: -1, Format: format},
	}
}

func (s *mockPGServer) handleSimpleQuery(w *wire.Writer, tx *connTxState, query string) bool {
	trimmed := strings.TrimSpace(query)
	if trimmed == "" {
		return w.WriteBackend(&wire.EmptyQueryResponse{}, &wire.ReadyForQuery{TxStatus: tx.status}) == nil
	}

	upper := strings.ToUpper(trimmed)
	if strings.HasPrefix(upper, "BEGIN") {
		s.mu.Lock()
		s.lastBeginSQL = trimmed
		tx.snapshot = slices.Clone(s.rows)
		tx.staged = slices.Clone(s.rows)
		s.mu.Unlock()
		tx.status = wire.TxInTransaction
		return w.WriteBackend(&wire.CommandComplete{CommandTag: "BEGIN"}, &wire.ReadyForQuery{TxStatus: tx.status}) == nil
	}
	if upper == "COMMIT" {
		if tx.status == wire.TxInTransaction {
			s.mu.Lock()
			s.rows = slices.Clone(tx.staged)
			s.mu.Unlock()
		}
		tx.snapshot = nil
		tx.staged = nil
		tx.status = wire.TxIdle
		return w.WriteBackend(&wire.CommandComplete{CommandTag: "COMMIT"}, &wire.ReadyForQuery{TxStatus: tx.status}) == nil
	}
	if upper == "ROLLBACK" {
		tx.snapshot = nil
		tx.staged = nil
		tx.status = wire.TxIdle
		return w.WriteBackend(&wire.CommandComplete{CommandTag: "ROLLBACK"}, &wire.ReadyForQuery{TxStatus: tx.status}) == nil
	}

	if tx.status == wire.TxFailed {
		return w.WriteBackend(
			&wire.PGError{
				Severity: "ERROR",
				Code:     "25P02",
				Message:  "current transaction is aborted, commands ignored until end of transaction block",
			},
			&wire.ReadyForQuery{TxStatus: tx.status},
		) == nil
	}

	// Support multi-statement simple queries separated by ';' for RowsNextResultSet tests.
	if upper == "SELECT 1; SELECT 2" {
		return w.WriteBackend(
			&wire.RowDescription{Fields: []wire.FieldDescription{{Name: "a", TypeOID: uint32(oids.Int4), TypeSize: 4, Format: wire.FormatText}}},
			&wire.DataRow{Values: [][]byte{[]byte("1")}},
			&wire.CommandComplete{CommandTag: "SELECT 1"},
			&wire.RowDescription{Fields: []wire.FieldDescription{{Name: "b", TypeOID: uint32(oids.Text), TypeSize: -1, Format: wire.FormatText}}},
			&wire.DataRow{Values: [][]byte{[]byte("two")}},
			&wire.CommandComplete{CommandTag: "SELECT 1"},
			&wire.ReadyForQuery{TxStatus: tx.status},
		) == nil
	}

	if !s.executeStatement(w, tx, trimmed, nil, true) {
		return false
	}
	return w.WriteBackend(&wire.ReadyForQuery{TxStatus: tx.status}) == nil
}

func (s *mockPGServer) executeStatement(w *wire.Writer, tx *connTxState, query string, params [][]byte, includeRowDesc bool) bool {
	if s.cfg.slowQueryDelay > 0 && strings.Contains(strings.ToUpper(query), "SLEEP") {
		time.Sleep(s.cfg.slowQueryDelay)
	}

	upper := strings.ToUpper(strings.TrimSpace(query))

	switch {
	case upper == "SELECT 1":
		var msgs []wire.BackendMessage
		if includeRowDesc {
			msgs = append(msgs, &wire.RowDescription{
				Fields: []wire.FieldDescription{{Name: "?column?", TypeOID: uint32(oids.Int4), TypeSize: 4, Format: wire.FormatText}},
			})
		}
		msgs = append(msgs,
			&wire.DataRow{Values: [][]byte{[]byte("1")}},
			&wire.CommandComplete{CommandTag: "SELECT 1"},
		)
		return w.WriteBackend(msgs...) == nil

	case upper == "SELECT DROP_EOF":
		_ = w.WriteBackend(&wire.RowDescription{
			Fields: []wire.FieldDescription{{Name: "x", TypeOID: uint32(oids.Int4), Format: wire.FormatText}},
		})
		return false

	case strings.Contains(upper, "RAISE_ERROR"):
		if tx.status == wire.TxInTransaction {
			tx.status = wire.TxFailed
		}
		return w.WriteBackend(&wire.PGError{
			Severity:       "ERROR",
			Code:           "23505",
			Message:        "duplicate key value violates unique constraint \"items_pkey\"",
			Detail:         "Key (id4)=(1) already exists.",
			Hint:           "Use ON CONFLICT DO UPDATE.",
			TableName:      "items",
			ConstraintName: "items_pkey",
		}) == nil

	case upper == "SELECT SIMPLE_TYPES":
		msgs := []wire.BackendMessage{
			&wire.RowDescription{Fields: []wire.FieldDescription{
				{Name: "t_text", TypeOID: uint32(oids.Text), TypeSize: -1, TypeModifier: -1, Format: wire.FormatText},
				{Name: "t_varchar", TypeOID: uint32(oids.Varchar), TypeSize: -1, TypeModifier: 68, Format: wire.FormatText},
				{Name: "t_int8", TypeOID: uint32(oids.Int8), TypeSize: 8, TypeModifier: -1, Format: wire.FormatText},
				{Name: "t_int4", TypeOID: uint32(oids.Int4), TypeSize: 4, TypeModifier: -1, Format: wire.FormatText},
				{Name: "t_bytea", TypeOID: uint32(oids.Bytea), TypeSize: -1, TypeModifier: -1, Format: wire.FormatText},
				{Name: "t_bool", TypeOID: uint32(oids.Bool), TypeSize: 1, TypeModifier: -1, Format: wire.FormatText},
				{Name: "t_null", TypeOID: uint32(oids.Text), TypeSize: -1, TypeModifier: -1, Format: wire.FormatText},
				{Name: "t_empty", TypeOID: uint32(oids.Text), TypeSize: -1, TypeModifier: -1, Format: wire.FormatText},
				{Name: "t_empty_b", TypeOID: uint32(oids.Bytea), TypeSize: -1, TypeModifier: -1, Format: wire.FormatText},
			}},
			&wire.DataRow{Values: [][]byte{
				[]byte("hello"),
				[]byte("vchar"),
				[]byte("9000000000000"),
				[]byte("-42"),
				[]byte(`\xdeadbeef`),
				[]byte("t"),
				nil,
				[]byte{},
				[]byte(`\x`),
			}},
			&wire.CommandComplete{CommandTag: "SELECT 1"},
		}
		return w.WriteBackend(msgs...) == nil

	case upper == "SELECT BINARY_TYPES":
		i8, _ := oids.EncodeInt8(9223372036854775800, oids.FormatBinary)
		i4, _ := oids.EncodeInt4(-123456, oids.FormatBinary)
		bRaw, _ := oids.EncodeBytea([]byte{0x00, 0x01, 0xff}, oids.FormatBinary)
		bEmpty, _ := oids.EncodeBytea([]byte{}, oids.FormatBinary)
		boolRaw, _ := oids.EncodeBool(true, oids.FormatBinary)
		msgs := []wire.BackendMessage{
			&wire.RowDescription{Fields: []wire.FieldDescription{
				{Name: "t_text", TypeOID: uint32(oids.Text), TypeSize: -1, Format: wire.FormatBinary},
				{Name: "t_int8", TypeOID: uint32(oids.Int8), TypeSize: 8, Format: wire.FormatBinary},
				{Name: "t_int4", TypeOID: uint32(oids.Int4), TypeSize: 4, Format: wire.FormatBinary},
				{Name: "t_bytea", TypeOID: uint32(oids.Bytea), TypeSize: -1, Format: wire.FormatBinary},
				{Name: "t_empty_b", TypeOID: uint32(oids.Bytea), TypeSize: -1, Format: wire.FormatBinary},
				{Name: "t_bool", TypeOID: uint32(oids.Bool), TypeSize: 1, Format: wire.FormatBinary},
				{Name: "t_null", TypeOID: uint32(oids.Bytea), TypeSize: -1, Format: wire.FormatBinary},
			}},
			&wire.DataRow{Values: [][]byte{
				[]byte("bin-str"),
				i8,
				i4,
				bRaw,
				bEmpty,
				boolRaw,
				nil,
			}},
			&wire.CommandComplete{CommandTag: "SELECT 1"},
		}
		return w.WriteBackend(msgs...) == nil

	case upper == "SELECT MANY_ROWS":
		var msgs []wire.BackendMessage
		msgs = append(msgs, &wire.RowDescription{
			Fields: []wire.FieldDescription{{Name: "n", TypeOID: uint32(oids.Int4), TypeSize: 4, Format: wire.FormatText}},
		})
		for i := 1; i <= 10; i++ {
			msgs = append(msgs, &wire.DataRow{Values: [][]byte{[]byte(strconv.Itoa(i))}})
		}
		msgs = append(msgs, &wire.CommandComplete{CommandTag: "SELECT 10"})
		return w.WriteBackend(msgs...) == nil

	case strings.HasPrefix(upper, "SELECT ECHO"):
		var msgs []wire.BackendMessage
		if includeRowDesc {
			msgs = append(msgs, &wire.RowDescription{Fields: []wire.FieldDescription{
				{Name: "c_int4", TypeOID: uint32(oids.Int4), TypeSize: 4, Format: wire.FormatText},
				{Name: "c_int8", TypeOID: uint32(oids.Int8), TypeSize: 8, Format: wire.FormatText},
				{Name: "c_text", TypeOID: uint32(oids.Text), TypeSize: -1, Format: wire.FormatText},
				{Name: "c_bytea", TypeOID: uint32(oids.Bytea), TypeSize: -1, Format: wire.FormatText},
				{Name: "c_bool", TypeOID: uint32(oids.Bool), TypeSize: 1, Format: wire.FormatText},
			}})
		}
		msgs = append(msgs,
			&wire.DataRow{Values: params},
			&wire.CommandComplete{CommandTag: "SELECT 1"},
		)
		return w.WriteBackend(msgs...) == nil

	case strings.HasPrefix(upper, "INSERT INTO ITEMS"):
		row, err := decodeMockItemRow(params)
		if err != nil {
			if tx.status == wire.TxInTransaction {
				tx.status = wire.TxFailed
			}
			return w.WriteBackend(&wire.PGError{Severity: "ERROR", Code: "22P02", Message: err.Error()}) == nil
		}
		if tx.status == wire.TxInTransaction {
			tx.staged = append(tx.staged, row)
		} else {
			s.mu.Lock()
			s.rows = append(s.rows, row)
			s.mu.Unlock()
		}
		return w.WriteBackend(&wire.CommandComplete{CommandTag: "INSERT 0 1"}) == nil

	case strings.HasPrefix(upper, "UPDATE ITEMS"):
		newName, err := oids.DecodeText(params[0], oids.FormatText)
		if err != nil {
			return w.WriteBackend(&wire.PGError{Severity: "ERROR", Code: "22P02", Message: err.Error()}) == nil
		}
		targetID, err := oids.DecodeInt4(params[1], oids.FormatText)
		if err != nil {
			return w.WriteBackend(&wire.PGError{Severity: "ERROR", Code: "22P02", Message: err.Error()}) == nil
		}
		var updated int64
		updateSlice := func(list []mockRow) {
			for i := range list {
				if list[i].id4 != nil && *list[i].id4 == targetID {
					cp := newName
					list[i].name = &cp
					updated++
				}
			}
		}
		if tx.status == wire.TxInTransaction {
			updateSlice(tx.staged)
		} else {
			s.mu.Lock()
			updateSlice(s.rows)
			s.mu.Unlock()
		}
		return w.WriteBackend(&wire.CommandComplete{CommandTag: fmt.Sprintf("UPDATE %d", updated)}) == nil

	case strings.HasPrefix(upper, "DELETE FROM ITEMS"):
		targetID, err := oids.DecodeInt4(params[0], oids.FormatText)
		if err != nil {
			return w.WriteBackend(&wire.PGError{Severity: "ERROR", Code: "22P02", Message: err.Error()}) == nil
		}
		filterRows := func(list []mockRow) ([]mockRow, int64) {
			var kept []mockRow
			var deleted int64
			for _, row := range list {
				if row.id4 != nil && *row.id4 == targetID {
					deleted++
					continue
				}
				kept = append(kept, row)
			}
			return kept, deleted
		}
		var deleted int64
		if tx.status == wire.TxInTransaction {
			tx.staged, deleted = filterRows(tx.staged)
		} else {
			s.mu.Lock()
			s.rows, deleted = filterRows(s.rows)
			s.mu.Unlock()
		}
		return w.WriteBackend(&wire.CommandComplete{CommandTag: fmt.Sprintf("DELETE %d", deleted)}) == nil

	case strings.HasPrefix(upper, "SELECT ID4, BIG8, NAME, DATA, ACTIVE FROM ITEMS"):
		var filterID *int32
		if len(params) == 1 && params[0] != nil {
			v, err := oids.DecodeInt4(params[0], oids.FormatText)
			if err != nil {
				return w.WriteBackend(&wire.PGError{Severity: "ERROR", Code: "22P02", Message: err.Error()}) == nil
			}
			filterID = &v
		}
		var snapshot []mockRow
		if tx.status == wire.TxInTransaction {
			snapshot = slices.Clone(tx.staged)
		} else {
			s.mu.Lock()
			snapshot = slices.Clone(s.rows)
			s.mu.Unlock()
		}
		var msgs []wire.BackendMessage
		if includeRowDesc {
			msgs = append(msgs, &wire.RowDescription{Fields: itemsFields(wire.FormatText)})
		}
		var count int
		for _, row := range snapshot {
			if filterID != nil && (row.id4 == nil || *row.id4 != *filterID) {
				continue
			}
			msgs = append(msgs, &wire.DataRow{Values: encodeMockItemRow(row)})
			count++
		}
		msgs = append(msgs, &wire.CommandComplete{CommandTag: fmt.Sprintf("SELECT %d", count)})
		return w.WriteBackend(msgs...) == nil

	case upper == "CREATE TABLE ITEMS (ID4 INT4)":
		return w.WriteBackend(&wire.CommandComplete{CommandTag: "CREATE TABLE"}) == nil

	default:
		if tx.status == wire.TxInTransaction {
			tx.status = wire.TxFailed
		}
		return w.WriteBackend(&wire.PGError{
			Severity: "ERROR",
			Code:     "42601",
			Message:  "unrecognized mock SQL: " + query,
		}) == nil
	}
}

func decodeMockItemRow(params [][]byte) (mockRow, error) {
	if len(params) != 5 {
		return mockRow{}, fmt.Errorf("expected 5 parameters, got %d", len(params))
	}
	var r mockRow
	if params[0] != nil {
		v, err := oids.DecodeInt4(params[0], oids.FormatText)
		if err != nil {
			return mockRow{}, err
		}
		r.id4 = &v
	}
	if params[1] != nil {
		v, err := oids.DecodeInt8(params[1], oids.FormatText)
		if err != nil {
			return mockRow{}, err
		}
		r.big8 = &v
	}
	if params[2] != nil {
		v, err := oids.DecodeText(params[2], oids.FormatText)
		if err != nil {
			return mockRow{}, err
		}
		r.name = &v
	}
	if params[3] != nil {
		v, err := oids.DecodeBytea(params[3], oids.FormatText)
		if err != nil {
			return mockRow{}, err
		}
		r.data = v
	}
	if params[4] != nil {
		v, err := oids.DecodeBool(params[4], oids.FormatText)
		if err != nil {
			return mockRow{}, err
		}
		r.active = &v
	}
	return r, nil
}

func encodeMockItemRow(r mockRow) [][]byte {
	vals := make([][]byte, 5)
	if r.id4 != nil {
		vals[0], _ = oids.EncodeInt4(*r.id4, oids.FormatText)
	}
	if r.big8 != nil {
		vals[1], _ = oids.EncodeInt8(*r.big8, oids.FormatText)
	}
	if r.name != nil {
		vals[2], _ = oids.EncodeText(*r.name, oids.FormatText)
	}
	if r.data != nil {
		vals[3], _ = oids.EncodeBytea(r.data, oids.FormatText)
	}
	if r.active != nil {
		vals[4], _ = oids.EncodeBool(*r.active, oids.FormatText)
	}
	return vals
}

// --- End-to-End Driver Tests via database/sql ---

func TestDriverRegistration(t *testing.T) {
	t.Parallel()
	if !slices.Contains(sql.Drivers(), DriverName) {
		t.Fatalf("sql.Drivers() = %v, missing %q", sql.Drivers(), DriverName)
	}
}

func TestAuthAndTLSHandshakes(t *testing.T) {
	t.Parallel()
	pki := newMockPKI(t, "localhost")

	t.Run("scram_sha256_tls_require", func(t *testing.T) {
		t.Parallel()
		srv := startMockPGServer(t, mockPGConfig{
			authMode:  wire.AuthSASL,
			user:      "alice",
			password:  "s3cr3t,p@ss",
			tlsConfig: &tls.Config{Certificates: []tls.Certificate{pki.serverCert}},
		})
		dsn := fmt.Sprintf("postgres://alice:s3cr3t%%2Cp%%40ss@%s/appdb?sslmode=require&application_name=testapp", srv.addr)
		db, err := sql.Open(DriverName, dsn)
		if err != nil {
			t.Fatalf("sql.Open: %v", err)
		}
		defer func() { _ = db.Close() }()

		if err := db.PingContext(context.Background()); err != nil {
			t.Fatalf("PingContext: %v", err)
		}

		srv.mu.Lock()
		defer srv.mu.Unlock()
		if len(srv.startups) == 0 {
			t.Fatalf("expected recorded startup params")
		}
		if srv.startups[0]["database"] != "appdb" || srv.startups[0]["application_name"] != "testapp" {
			t.Fatalf("unexpected startup params: %v", srv.startups[0])
		}
	})

	t.Run("scram_sha256_tls_verify_full_via_dsn", func(t *testing.T) {
		t.Parallel()
		srv := startMockPGServer(t, mockPGConfig{
			authMode:  wire.AuthSASL,
			user:      "alice",
			password:  "s3cr3t",
			tlsConfig: &tls.Config{Certificates: []tls.Certificate{pki.serverCert}},
		})
		dsn := fmt.Sprintf("host=localhost hostaddr=%s port=%s user=alice password=s3cr3t dbname=prod sslmode=verify-full sslrootcert=%s",
			srv.host, srv.port, pki.caCertPath)
		db, err := sql.Open(DriverName, dsn)
		if err != nil {
			t.Fatalf("sql.Open: %v", err)
		}
		defer func() { _ = db.Close() }()

		var one int64
		if err := db.QueryRowContext(context.Background(), "SELECT 1").Scan(&one); err != nil || one != 1 {
			t.Fatalf("SELECT 1 got (%d, %v), want (1, nil)", one, err)
		}
	})

	t.Run("scram_sha256_tls_verify_full_rejects_untrusted_cert", func(t *testing.T) {
		t.Parallel()
		srv := startMockPGServer(t, mockPGConfig{
			authMode:  wire.AuthSASL,
			user:      "alice",
			password:  "s3cr3t",
			tlsConfig: &tls.Config{Certificates: []tls.Certificate{pki.untrusted}},
		})
		dsn := fmt.Sprintf("host=localhost hostaddr=%s port=%s user=alice password=s3cr3t sslmode=verify-full sslrootcert=%s",
			srv.host, srv.port, pki.caCertPath)
		db, err := sql.Open(DriverName, dsn)
		if err != nil {
			t.Fatalf("sql.Open: %v", err)
		}
		defer func() { _ = db.Close() }()

		if err := db.PingContext(context.Background()); err == nil {
			t.Fatalf("expected untrusted cert error, got nil")
		}
	})

	t.Run("scram_tampered_server_signature_rejected", func(t *testing.T) {
		t.Parallel()
		srv := startMockPGServer(t, mockPGConfig{
			authMode:    wire.AuthSASL,
			user:        "alice",
			password:    "s3cr3t",
			tamperSCRAM: true,
		})
		dsn := fmt.Sprintf("postgres://alice:s3cr3t@%s/db?sslmode=disable", srv.addr)
		db, err := sql.Open(DriverName, dsn)
		if err != nil {
			t.Fatalf("sql.Open: %v", err)
		}
		defer func() { _ = db.Close() }()

		err = db.PingContext(context.Background())
		if !errors.Is(err, auth.ErrInvalidServerSignature) {
			t.Fatalf("Ping err = %v, want %v", err, auth.ErrInvalidServerSignature)
		}
	})

	t.Run("md5_auth_with_ssl_prefer_fallback", func(t *testing.T) {
		t.Parallel()
		srv := startMockPGServer(t, mockPGConfig{
			authMode: wire.AuthMD5Password,
			user:     "md5user",
			password: "md5password",
		})
		dsn := fmt.Sprintf("host=%s port=%s user=md5user password=md5password sslmode=prefer", srv.host, srv.port)
		db, err := sql.Open(DriverName, dsn)
		if err != nil {
			t.Fatalf("sql.Open: %v", err)
		}
		defer func() { _ = db.Close() }()

		if err := db.PingContext(context.Background()); err != nil {
			t.Fatalf("PingContext: %v", err)
		}
	})

	t.Run("cleartext_auth_and_wrong_password_pgerror", func(t *testing.T) {
		t.Parallel()
		srv := startMockPGServer(t, mockPGConfig{
			authMode: wire.AuthCleartextPassword,
			user:     "clearuser",
			password: "good-password",
		})

		okDB, err := sql.Open(DriverName, fmt.Sprintf("postgres://clearuser:good-password@%s/db?sslmode=disable", srv.addr))
		if err != nil {
			t.Fatalf("sql.Open: %v", err)
		}
		defer func() { _ = okDB.Close() }()
		if err := okDB.PingContext(context.Background()); err != nil {
			t.Fatalf("PingContext valid password: %v", err)
		}

		badDB, err := sql.Open(DriverName, fmt.Sprintf("postgres://clearuser:bad-password@%s/db?sslmode=disable", srv.addr))
		if err != nil {
			t.Fatalf("sql.Open: %v", err)
		}
		defer func() { _ = badDB.Close() }()
		err = badDB.PingContext(context.Background())
		var pgErr *wire.PGError
		if !errors.As(err, &pgErr) || pgErr.Code != "28P01" {
			t.Fatalf("expected PGError 28P01, got %v", err)
		}
	})

	t.Run("ssl_require_fails_when_server_rejects", func(t *testing.T) {
		t.Parallel()
		srv := startMockPGServer(t, mockPGConfig{authMode: wire.AuthOK})
		db, err := sql.Open(DriverName, fmt.Sprintf("postgres://postgres@%s/db?sslmode=require", srv.addr))
		if err != nil {
			t.Fatalf("sql.Open: %v", err)
		}
		defer func() { _ = db.Close() }()
		err = db.PingContext(context.Background())
		if !errors.Is(err, auth.ErrSSLNotSupported) {
			t.Fatalf("err = %v, want ErrSSLNotSupported", err)
		}
	})

	t.Run("connector_with_custom_tls_config", func(t *testing.T) {
		t.Parallel()
		srv := startMockPGServer(t, mockPGConfig{
			authMode:  wire.AuthSASL,
			user:      "alice",
			password:  "pw",
			tlsConfig: &tls.Config{Certificates: []tls.Certificate{pki.serverCert}},
		})
		conn, err := NewConnector(
			fmt.Sprintf("postgres://alice:pw@%s/db?sslmode=verify-ca", srv.addr),
			WithTLSConfig(&tls.Config{RootCAs: pki.caPool}),
			WithConnectTimeout(3*time.Second),
		)
		if err != nil {
			t.Fatalf("NewConnector: %v", err)
		}
		db := sql.OpenDB(conn)
		defer func() { _ = db.Close() }()
		if err := db.PingContext(context.Background()); err != nil {
			t.Fatalf("PingContext: %v", err)
		}
	})

	t.Run("sslmode_require_and_prefer_with_sslrootcert_without_sslservername", func(t *testing.T) {
		t.Parallel()

		// Build a CA and server cert whose only SAN is DNS "db.only.internal" (no 127.0.0.1 IP SAN),
		// proving sslmode=require/prefer + sslrootcert verifies the CA chain without hostname matching.
		makeCA := func(cn string) (*x509.Certificate, *ecdsa.PrivateKey, []byte, *x509.CertPool) {
			key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				t.Fatalf("GenerateKey CA: %v", err)
			}
			tmpl := &x509.Certificate{
				SerialNumber:          big.NewInt(1),
				Subject:               pkix.Name{CommonName: cn},
				NotBefore:             time.Now().Add(-time.Hour),
				NotAfter:              time.Now().Add(24 * time.Hour),
				KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
				BasicConstraintsValid: true,
				IsCA:                  true,
			}
			der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
			if err != nil {
				t.Fatalf("CreateCertificate CA: %v", err)
			}
			cert, err := x509.ParseCertificate(der)
			if err != nil {
				t.Fatalf("ParseCertificate CA: %v", err)
			}
			pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
			pool := x509.NewCertPool()
			pool.AddCert(cert)
			return cert, key, pemBytes, pool
		}
		makeDNSOnlyLeaf := func(caCert *x509.Certificate, caKey *ecdsa.PrivateKey, dnsName string) tls.Certificate {
			key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				t.Fatalf("GenerateKey leaf: %v", err)
			}
			tmpl := &x509.Certificate{
				SerialNumber: big.NewInt(2),
				Subject:      pkix.Name{CommonName: dnsName},
				NotBefore:    time.Now().Add(-time.Hour),
				NotAfter:     time.Now().Add(24 * time.Hour),
				KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
				ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
				DNSNames:     []string{dnsName},
			}
			der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &key.PublicKey, caKey)
			if err != nil {
				t.Fatalf("CreateCertificate leaf: %v", err)
			}
			return tls.Certificate{
				Certificate: [][]byte{der, caCert.Raw},
				PrivateKey:  key,
			}
		}

		caCert, caKey, caPEM, caPool := makeCA("pgwire-ca-only")
		badCA, badKey, _, _ := makeCA("pgwire-untrusted-ca-only")
		trustedCert := makeDNSOnlyLeaf(caCert, caKey, "db.only.internal")
		untrustedCert := makeDNSOnlyLeaf(badCA, badKey, "db.only.internal")

		caFile := filepath.Join(t.TempDir(), "ca_only.pem")
		if err := os.WriteFile(caFile, caPEM, 0o600); err != nil {
			t.Fatalf("write ca_only.pem: %v", err)
		}

		trustedSrv := startMockPGServer(t, mockPGConfig{
			authMode:  wire.AuthSASL,
			user:      "Åke",
			password:  "café_à",
			tlsConfig: &tls.Config{Certificates: []tls.Certificate{trustedCert}},
		})
		untrustedSrv := startMockPGServer(t, mockPGConfig{
			authMode:  wire.AuthSASL,
			user:      "Åke",
			password:  "café_à",
			tlsConfig: &tls.Config{Certificates: []tls.Certificate{untrustedCert}},
		})
		plainSrv := startMockPGServer(t, mockPGConfig{
			authMode: wire.AuthSASL,
			user:     "Åke",
			password: "café_à",
		})

		for _, mode := range []string{"require", "prefer"} {
			// Trusted CA without sslservername succeeds (CA-chain check without hostname match).
			dsn := fmt.Sprintf("host=%s port=%s user=Åke password=café_à dbname=café_à sslmode=%s sslrootcert=%s",
				trustedSrv.host, trustedSrv.port, mode, caFile)
			db, err := sql.Open(DriverName, dsn)
			if err != nil {
				t.Fatalf("sql.Open(%s trusted): %v", mode, err)
			}
			var one int64
			err = db.QueryRowContext(context.Background(), "SELECT 1").Scan(&one)
			_ = db.Close()
			if err != nil || one != 1 {
				t.Fatalf("sslmode=%s + sslrootcert trusted got (%d, %v), want (1, nil)", mode, one, err)
			}

			// Untrusted CA must fail verification.
			badDSN := fmt.Sprintf("host=%s port=%s user=Åke password=café_à sslmode=%s sslrootcert=%s",
				untrustedSrv.host, untrustedSrv.port, mode, caFile)
			badDB, err := sql.Open(DriverName, badDSN)
			if err != nil {
				t.Fatalf("sql.Open(%s untrusted): %v", mode, err)
			}
			err = badDB.PingContext(context.Background())
			_ = badDB.Close()
			if err == nil {
				t.Fatalf("sslmode=%s + sslrootcert expected untrusted cert error, got nil", mode)
			}
		}

		// sslmode=prefer + sslrootcert falls back to plaintext when server rejects SSL ('N').
		preferPlainDSN := fmt.Sprintf("host=%s port=%s user=Åke password=café_à sslmode=prefer sslrootcert=%s",
			plainSrv.host, plainSrv.port, caFile)
		preferPlainDB, err := sql.Open(DriverName, preferPlainDSN)
		if err != nil {
			t.Fatalf("sql.Open(prefer plaintext): %v", err)
		}
		if err := preferPlainDB.PingContext(context.Background()); err != nil {
			_ = preferPlainDB.Close()
			t.Fatalf("sslmode=prefer + sslrootcert plaintext fallback failed: %v", err)
		}
		_ = preferPlainDB.Close()

		// sslmode=require + sslrootcert + sslservername verifies both CA and hostname.
		matchDSN := fmt.Sprintf("postgres://%%C3%%85ke:caf%%C3%%A9_%%C3%%A0@%s/db?sslmode=require&sslrootcert=%s&sslservername=db.only.internal",
			trustedSrv.addr, caFile)
		matchDB, err := sql.Open(DriverName, matchDSN)
		if err != nil {
			t.Fatalf("sql.Open(require + matching sslservername): %v", err)
		}
		if err := matchDB.PingContext(context.Background()); err != nil {
			_ = matchDB.Close()
			t.Fatalf("sslmode=require + matching sslservername failed: %v", err)
		}
		_ = matchDB.Close()

		mismatchDSN := fmt.Sprintf("postgres://%%C3%%85ke:caf%%C3%%A9_%%C3%%A0@%s/db?sslmode=require&sslrootcert=%s&sslservername=wrong.internal",
			trustedSrv.addr, caFile)
		mismatchDB, err := sql.Open(DriverName, mismatchDSN)
		if err != nil {
			t.Fatalf("sql.Open(require + mismatch sslservername): %v", err)
		}
		if err := mismatchDB.PingContext(context.Background()); err == nil {
			_ = mismatchDB.Close()
			t.Fatalf("sslmode=require + mismatched sslservername expected error, got nil")
		}
		_ = mismatchDB.Close()

		// WithTLSConfig(&tls.Config{RootCAs: caPool}) under sslmode=require also works without ServerName.
		conn, err := NewConnector(
			fmt.Sprintf("postgres://%%C3%%85ke:caf%%C3%%A9_%%C3%%A0@%s/db?sslmode=require", trustedSrv.addr),
			WithTLSConfig(&tls.Config{RootCAs: caPool}),
		)
		if err != nil {
			t.Fatalf("NewConnector(require + RootCAs): %v", err)
		}
		customDB := sql.OpenDB(conn)
		if err := customDB.PingContext(context.Background()); err != nil {
			_ = customDB.Close()
			t.Fatalf("NewConnector(require + RootCAs) Ping failed: %v", err)
		}
		_ = customDB.Close()

		badConn, err := NewConnector(
			fmt.Sprintf("postgres://%%C3%%85ke:caf%%C3%%A9_%%C3%%A0@%s/db?sslmode=require", untrustedSrv.addr),
			WithTLSConfig(&tls.Config{RootCAs: caPool}),
		)
		if err != nil {
			t.Fatalf("NewConnector(require + RootCAs untrusted): %v", err)
		}
		badCustomDB := sql.OpenDB(badConn)
		if err := badCustomDB.PingContext(context.Background()); err == nil {
			_ = badCustomDB.Close()
			t.Fatalf("NewConnector(require + RootCAs) expected error for untrusted cert, got nil")
		}
		_ = badCustomDB.Close()
	})
}

func TestSimpleAndExtendedQueryTypesAndMetadata(t *testing.T) {
	t.Parallel()
	srv := startMockPGServer(t, mockPGConfig{authMode: wire.AuthOK})
	db, err := sql.Open(DriverName, fmt.Sprintf("postgres://postgres@%s/db?sslmode=disable", srv.addr))
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	defer func() { _ = db.Close() }()

	ctx := context.Background()

	// Simple query DDL.
	res, err := db.ExecContext(ctx, "CREATE TABLE items (id4 INT4)")
	if err != nil {
		t.Fatalf("DDL ExecContext: %v", err)
	}
	if _, err := res.LastInsertId(); !errors.Is(err, ErrLastInsertIdUnsupported) {
		t.Fatalf("LastInsertId err = %v, want ErrLastInsertIdUnsupported", err)
	}
	if aff, err := res.RowsAffected(); err != nil || aff != 0 {
		t.Fatalf("DDL RowsAffected = (%d, %v), want (0, nil)", aff, err)
	}

	// Simple Query text format with NULL vs empty + ColumnTypes metadata.
	rows, err := db.QueryContext(ctx, "SELECT SIMPLE_TYPES")
	if err != nil {
		t.Fatalf("QueryContext simple: %v", err)
	}
	colTypes, err := rows.ColumnTypes()
	if err != nil {
		t.Fatalf("ColumnTypes: %v", err)
	}
	if len(colTypes) != 9 {
		t.Fatalf("len(ColumnTypes) = %d, want 9", len(colTypes))
	}
	if colTypes[0].DatabaseTypeName() != "TEXT" || colTypes[0].ScanType() != reflect.TypeOf("") {
		t.Fatalf("col 0 type=%q scan=%v", colTypes[0].DatabaseTypeName(), colTypes[0].ScanType())
	}
	if l, ok := colTypes[0].Length(); !ok || l != math.MaxInt64 {
		t.Fatalf("col 0 length = (%d, %v), want (MaxInt64, true)", l, ok)
	}
	if l, ok := colTypes[1].Length(); !ok || l != 64 {
		t.Fatalf("varchar(64) length = (%d, %v), want (64, true)", l, ok)
	}
	if colTypes[2].DatabaseTypeName() != "INT8" || colTypes[2].ScanType() != reflect.TypeOf(int64(0)) {
		t.Fatalf("col 2 type=%q scan=%v", colTypes[2].DatabaseTypeName(), colTypes[2].ScanType())
	}
	if colTypes[3].DatabaseTypeName() != "INT4" || colTypes[3].ScanType() != reflect.TypeOf(int32(0)) {
		t.Fatalf("col 3 type=%q scan=%v", colTypes[3].DatabaseTypeName(), colTypes[3].ScanType())
	}
	if colTypes[4].DatabaseTypeName() != "BYTEA" || colTypes[4].ScanType() != reflect.TypeOf([]byte(nil)) {
		t.Fatalf("col 4 type=%q scan=%v", colTypes[4].DatabaseTypeName(), colTypes[4].ScanType())
	}
	if colTypes[5].DatabaseTypeName() != "BOOL" || colTypes[5].ScanType() != reflect.TypeOf(false) {
		t.Fatalf("col 5 type=%q scan=%v", colTypes[5].DatabaseTypeName(), colTypes[5].ScanType())
	}
	if _, ok := colTypes[0].Nullable(); ok {
		t.Fatalf("expected unknown nullability (ok=false)")
	}
	if _, _, ok := colTypes[3].DecimalSize(); ok {
		t.Fatalf("expected DecimalSize ok=false for INT4")
	}

	if !rows.Next() {
		t.Fatalf("expected 1 row, err=%v", rows.Err())
	}
	var (
		tText, tVarchar string
		tInt8           int64
		tInt4           int32
		tBytea          []byte
		tBool           bool
		tNull           sql.NullString
		tEmpty          sql.NullString
		tEmptyB         []byte
	)
	if err := rows.Scan(&tText, &tVarchar, &tInt8, &tInt4, &tBytea, &tBool, &tNull, &tEmpty, &tEmptyB); err != nil {
		t.Fatalf("Scan simple: %v", err)
	}
	if err := rows.Close(); err != nil {
		t.Fatalf("rows.Close: %v", err)
	}
	if tText != "hello" || tVarchar != "vchar" || tInt8 != 9000000000000 || tInt4 != -42 || !tBool {
		t.Fatalf("unexpected scanned scalars: %q %q %d %d %v", tText, tVarchar, tInt8, tInt4, tBool)
	}
	if string(tBytea) != "\xde\xad\xbe\xef" {
		t.Fatalf("tBytea = %x, want deadbeef", tBytea)
	}
	if tNull.Valid {
		t.Fatalf("expected tNull.Valid=false, got %+v", tNull)
	}
	if !tEmpty.Valid || tEmpty.String != "" {
		t.Fatalf("expected non-null empty string, got %+v", tEmpty)
	}
	if tEmptyB == nil || len(tEmptyB) != 0 {
		t.Fatalf("expected non-nil empty []byte{}, got %#v", tEmptyB)
	}

	// Binary wire result decoding check.
	binRows, err := db.QueryContext(ctx, "SELECT BINARY_TYPES")
	if err != nil {
		t.Fatalf("QueryContext binary: %v", err)
	}
	if !binRows.Next() {
		t.Fatalf("expected binary row, err=%v", binRows.Err())
	}
	var (
		bBytea, bEmptyB, bNullRaw []byte
		bText                     string
		bInt8                     int64
		bInt4                     int32
		bBool                     bool
	)
	if err := binRows.Scan(&bText, &bInt8, &bInt4, &bBytea, &bEmptyB, &bBool, &bNullRaw); err != nil {
		t.Fatalf("Scan binary: %v", err)
	}
	_ = binRows.Close()
	if bText != "bin-str" || bInt8 != 9223372036854775800 || bInt4 != -123456 || !bBool {
		t.Fatalf("unexpected binary scalars: %q %d %d %v", bText, bInt8, bInt4, bBool)
	}
	if !slices.Equal(bBytea, []byte{0x00, 0x01, 0xff}) || bEmptyB == nil || len(bEmptyB) != 0 || bNullRaw != nil {
		t.Fatalf("unexpected binary bytea/null: %#v %#v %#v", bBytea, bEmptyB, bNullRaw)
	}

	// Multi-statement Simple Query NextResultSet (both mid-stream and after exhausting rows).
	multiRows, err := db.QueryContext(ctx, "SELECT 1; SELECT 2")
	if err != nil {
		t.Fatalf("QueryContext multi: %v", err)
	}
	var a int32
	if !multiRows.Next() || multiRows.Scan(&a) != nil || a != 1 {
		t.Fatalf("first result set failed: a=%d err=%v", a, multiRows.Err())
	}
	// Call NextResultSet directly without draining Next() to EOF first.
	if !multiRows.NextResultSet() {
		t.Fatalf("expected second result set, err=%v", multiRows.Err())
	}
	var b string
	if !multiRows.Next() || multiRows.Scan(&b) != nil || b != "two" {
		t.Fatalf("second result set failed: b=%q err=%v", b, multiRows.Err())
	}
	if multiRows.Next() {
		t.Fatalf("expected EOF after second result set")
	}
	if multiRows.NextResultSet() {
		t.Fatalf("expected no third result set")
	}
	_ = multiRows.Close()

	// Also verify NextResultSet after exhausting first result set to EOF.
	multiRows2, err := db.QueryContext(ctx, "SELECT 1; SELECT 2")
	if err != nil {
		t.Fatalf("QueryContext multi2: %v", err)
	}
	if !multiRows2.Next() || multiRows2.Next() {
		t.Fatalf("expected 1 row then EOF in first result set")
	}
	if !multiRows2.NextResultSet() || !multiRows2.Next() || multiRows2.Scan(&b) != nil || b != "two" {
		t.Fatalf("exhausted-then-NextResultSet failed: b=%q err=%v", b, multiRows2.Err())
	}
	_ = multiRows2.Close()

	// Extended Query ExecContext & QueryContext (Parse/Bind/Execute/Sync) + NULL vs empty.
	if res, err = db.ExecContext(ctx,
		"INSERT INTO items VALUES ($1, $2, $3, $4, $5)",
		int32(10), int64(100000000010), "alpha", []byte{0xca, 0xfe}, true,
	); err != nil {
		t.Fatalf("ExecContext insert 1: %v", err)
	} else if aff, err := res.RowsAffected(); err != nil || aff != 1 {
		t.Fatalf("RowsAffected = (%d, %v), want (1, nil)", aff, err)
	}

	// Insert row with empty string, empty non-nil bytea, and SQL NULLs.
	var nilInt32 *int32
	if _, err := db.ExecContext(ctx,
		"INSERT INTO items VALUES ($1, $2, $3, $4, $5)",
		int32(20), nil, "", []byte{}, nilInt32,
	); err != nil {
		t.Fatalf("ExecContext insert empty/null: %v", err)
	}

	// Insert row with NULL name and NULL bytea.
	if _, err := db.ExecContext(ctx,
		"INSERT INTO items VALUES ($1, $2, $3, $4, $5)",
		int32(30), int64(0), sql.NullString{Valid: false}, []byte(nil), false,
	); err != nil {
		t.Fatalf("ExecContext insert nulls: %v", err)
	}

	// Verify Parse ParameterOIDs and Bind Parameters on wire for echo query.
	var (
		eI4    int32
		eI8    int64
		eTxt   sql.NullString
		eBytea []byte
		eBool  sql.NullBool
	)
	err = db.QueryRowContext(ctx, "SELECT ECHO",
		int32(7), int64(777), "", []byte{}, nil,
	).Scan(&eI4, &eI8, &eTxt, &eBytea, &eBool)
	if err != nil {
		t.Fatalf("QueryRowContext echo: %v", err)
	}
	if eI4 != 7 || eI8 != 777 || !eTxt.Valid || eTxt.String != "" || eBytea == nil || len(eBytea) != 0 || eBool.Valid {
		t.Fatalf("unexpected echo scan: %d %d %+v %#v %+v", eI4, eI8, eTxt, eBytea, eBool)
	}

	srv.mu.Lock()
	gotOIDs := slices.Clone(srv.lastParseOIDs)
	gotBind := cloneByteSlices(srv.lastBindRaw)
	srv.mu.Unlock()
	wantOIDs := []uint32{uint32(oids.Int4), uint32(oids.Int8), uint32(oids.Text), uint32(oids.Bytea), 0}
	if !slices.Equal(gotOIDs, wantOIDs) {
		t.Fatalf("lastParseOIDs = %v, want %v", gotOIDs, wantOIDs)
	}
	if gotBind[2] == nil || len(gotBind[2]) != 0 {
		t.Fatalf("expected non-nil empty text bind param, got %#v", gotBind[2])
	}
	if string(gotBind[3]) != `\x` {
		t.Fatalf("expected \\x empty bytea bind param, got %#v", gotBind[3])
	}
	if gotBind[4] != nil {
		t.Fatalf("expected nil SQL NULL bind param, got %#v", gotBind[4])
	}

	// Verify UPDATE & DELETE rows affected via Extended Query.
	if res, err = db.ExecContext(ctx, "UPDATE items SET name = $1 WHERE id4 = $2", "alpha-2", int32(10)); err != nil {
		t.Fatalf("ExecContext update: %v", err)
	} else if aff, err := res.RowsAffected(); err != nil || aff != 1 {
		t.Fatalf("update RowsAffected = (%d, %v), want (1, nil)", aff, err)
	}
	if res, err = db.ExecContext(ctx, "DELETE FROM items WHERE id4 = $1", int32(30)); err != nil {
		t.Fatalf("ExecContext delete: %v", err)
	} else if aff, err := res.RowsAffected(); err != nil || aff != 1 {
		t.Fatalf("delete RowsAffected = (%d, %v), want (1, nil)", aff, err)
	}

	if srv.simpleCount.Load() == 0 || srv.extendedCount.Load() == 0 {
		t.Fatalf("expected both simple (%d) and extended (%d) queries executed", srv.simpleCount.Load(), srv.extendedCount.Load())
	}
}

func TestPreparedStatementsAndTransactions(t *testing.T) {
	t.Parallel()
	srv := startMockPGServer(t, mockPGConfig{authMode: wire.AuthOK})
	db, err := sql.Open(DriverName, fmt.Sprintf("postgres://postgres@%s/db?sslmode=disable", srv.addr))
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	defer func() { _ = db.Close() }()
	ctx := context.Background()

	// Prepared statement reuse + 0-row and 1-row scans.
	insStmt, err := db.PrepareContext(ctx, "INSERT INTO items VALUES ($1, $2, $3, $4, $5)")
	if err != nil {
		t.Fatalf("Prepare insert: %v", err)
	}
	if _, err := insStmt.ExecContext(ctx, int32(1), int64(100), "one", []byte("b1"), true); err != nil {
		t.Fatalf("stmt Exec 1: %v", err)
	}
	if _, err := insStmt.ExecContext(ctx, int32(2), int64(200), "two", []byte("b2"), false); err != nil {
		t.Fatalf("stmt Exec 2: %v", err)
	}
	if err := insStmt.Close(); err != nil {
		t.Fatalf("insStmt.Close: %v", err)
	}

	selStmt, err := db.PrepareContext(ctx, "SELECT id4, big8, name, data, active FROM items WHERE id4 = $1")
	if err != nil {
		t.Fatalf("Prepare select: %v", err)
	}
	// Wrong arg count caught by NumInput().
	if _, err := selStmt.QueryContext(ctx); err == nil {
		t.Fatalf("expected arg count mismatch error for prepared stmt")
	}

	// 0-row query still exposes Columns() cleanly.
	zeroRows, err := selStmt.QueryContext(ctx, int32(999))
	if err != nil {
		t.Fatalf("stmt Query 0 rows: %v", err)
	}
	cols, err := zeroRows.Columns()
	if err != nil || !slices.Equal(cols, []string{"id4", "big8", "name", "data", "active"}) {
		t.Fatalf("0-row Columns = (%v, %v)", cols, err)
	}
	if zeroRows.Next() {
		t.Fatalf("expected no rows for id4=999")
	}
	_ = zeroRows.Close()

	var (
		id4    int32
		big8   int64
		name   string
		data   []byte
		active bool
	)
	if err := selStmt.QueryRowContext(ctx, int32(2)).Scan(&id4, &big8, &name, &data, &active); err != nil {
		t.Fatalf("stmt QueryRow: %v", err)
	}
	if id4 != 2 || big8 != 200 || name != "two" || string(data) != "b2" || active {
		t.Fatalf("unexpected prepared scan: %d %d %q %q %v", id4, big8, name, data, active)
	}
	if err := selStmt.Close(); err != nil {
		t.Fatalf("selStmt.Close: %v", err)
	}
	if srv.closeCount.Load() < 2 {
		t.Fatalf("expected Close frames sent for closed prepared statements, got %d", srv.closeCount.Load())
	}

	// Transaction Rollback discards staged writes.
	tx1, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable, ReadOnly: false})
	if err != nil {
		t.Fatalf("BeginTx 1: %v", err)
	}
	srv.mu.Lock()
	beginSQL := srv.lastBeginSQL
	srv.mu.Unlock()
	if beginSQL != "BEGIN ISOLATION LEVEL SERIALIZABLE" {
		t.Fatalf("beginSQL = %q, want BEGIN ISOLATION LEVEL SERIALIZABLE", beginSQL)
	}
	if _, err := tx1.ExecContext(ctx, "INSERT INTO items VALUES ($1, $2, $3, $4, $5)", int32(3), int64(300), "rolled-back", []byte("x"), true); err != nil {
		t.Fatalf("tx1 Exec: %v", err)
	}
	if err := tx1.Rollback(); err != nil {
		t.Fatalf("tx1.Rollback: %v", err)
	}

	var count int
	rows, err := db.QueryContext(ctx, "SELECT id4, big8, name, data, active FROM items")
	if err != nil {
		t.Fatalf("Query items after rollback: %v", err)
	}
	for rows.Next() {
		count++
	}
	_ = rows.Close()
	if count != 2 {
		t.Fatalf("item count after rollback = %d, want 2", count)
	}

	// Transaction Commit persists staged writes.
	tx2, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("BeginTx 2: %v", err)
	}
	if _, err := tx2.ExecContext(ctx, "INSERT INTO items VALUES ($1, $2, $3, $4, $5)", int32(4), int64(400), "committed", []byte("ok"), true); err != nil {
		t.Fatalf("tx2 Exec: %v", err)
	}
	if err := tx2.Commit(); err != nil {
		t.Fatalf("tx2.Commit: %v", err)
	}

	rows2, err := db.QueryContext(ctx, "SELECT id4, big8, name, data, active FROM items WHERE id4 = $1", int32(4))
	if err != nil {
		t.Fatalf("Query committed row: %v", err)
	}
	if !rows2.Next() {
		t.Fatalf("expected committed row id4=4, err=%v", rows2.Err())
	}
	_ = rows2.Close()

	// Failed statement inside transaction sets TxFailed; Rollback restores healthy pooled conn.
	tx3, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("BeginTx 3: %v", err)
	}
	_, err = tx3.ExecContext(ctx, "SELECT RAISE_ERROR")
	var pgErr *wire.PGError
	if !errors.As(err, &pgErr) || pgErr.Code != "23505" {
		t.Fatalf("expected PGError 23505 inside tx, got %v", err)
	}
	if err := tx3.Rollback(); err != nil {
		t.Fatalf("tx3.Rollback: %v", err)
	}
	if err := db.PingContext(ctx); err != nil {
		t.Fatalf("PingContext after rolled-back failed tx: %v", err)
	}
}

func TestPGErrorSurfacingAndEdgeCases(t *testing.T) {
	t.Parallel()
	srv := startMockPGServer(t, mockPGConfig{
		authMode:       wire.AuthOK,
		slowQueryDelay: 200 * time.Millisecond,
	})
	db, err := sql.Open(DriverName, fmt.Sprintf("postgres://postgres@%s/db?sslmode=disable", srv.addr))
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	db.SetMaxOpenConns(1)
	defer func() { _ = db.Close() }()
	ctx := context.Background()

	// Structured PGError surfacing on simple, extended, and prepare.
	_, err = db.ExecContext(ctx, "SELECT RAISE_ERROR")
	var pgErr *wire.PGError
	if !errors.As(err, &pgErr) {
		t.Fatalf("expected *wire.PGError, got %T (%v)", err, err)
	}
	if pgErr.Code != "23505" || pgErr.ConstraintName != "items_pkey" || pgErr.Detail == "" {
		t.Fatalf("unexpected PGError fields: %+v", pgErr)
	}

	if _, err = db.PrepareContext(ctx, "SYNTAX ERROR"); !errors.As(err, &pgErr) || pgErr.Code != "42601" {
		t.Fatalf("expected 42601 on PrepareContext, got %v", err)
	}

	// Named parameters rejected clearly.
	if _, err := db.ExecContext(ctx, "SELECT $1", sql.Named("foo", 1)); !errors.Is(err, ErrNamedParametersUnsupported) {
		t.Fatalf("named param err = %v, want ErrNamedParametersUnsupported", err)
	}

	// Early rows close (QueryRow on 10-row query) drains cleanly on single pooled connection.
	var firstVal int32
	if err := db.QueryRowContext(ctx, "SELECT MANY_ROWS").Scan(&firstVal); err != nil || firstVal != 1 {
		t.Fatalf("QueryRow MANY_ROWS = (%d, %v), want (1, nil)", firstVal, err)
	}
	// Verify connection is completely synced after early close.
	var one int32
	if err := db.QueryRowContext(ctx, "SELECT 1").Scan(&one); err != nil || one != 1 {
		t.Fatalf("follow-up SELECT 1 after early close = (%d, %v)", one, err)
	}

	// Unexpected EOF mid-stream must NOT return nil/clean EOF.
	badRows, err := db.QueryContext(ctx, "SELECT DROP_EOF")
	if err != nil {
		t.Fatalf("expected RowDescription before EOF drop, got %v", err)
	}
	if badRows.Next() {
		t.Fatalf("expected Next()=false on dropped connection")
	}
	if !errors.Is(badRows.Err(), io.ErrUnexpectedEOF) {
		t.Fatalf("badRows.Err() = %v, want io.ErrUnexpectedEOF", badRows.Err())
	}
	_ = badRows.Close()

	// Pool replaces the broken conn automatically on next query.
	if err := db.QueryRowContext(ctx, "SELECT 1").Scan(&one); err != nil || one != 1 {
		t.Fatalf("recovery SELECT 1 = (%d, %v), want (1, nil)", one, err)
	}

	// Context cancellation mid-query discards broken conn and recovers on next query.
	cancelCtx, cancel := context.WithTimeout(ctx, 25*time.Millisecond)
	defer cancel()
	_, err = db.ExecContext(cancelCtx, "SELECT SLEEP")
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("slow query err = %v, want context.DeadlineExceeded", err)
	}
	if err := db.PingContext(ctx); err != nil {
		t.Fatalf("PingContext after timeout recovery: %v", err)
	}
}

func TestConcurrentQueriesRaceSafety(t *testing.T) {
	t.Parallel()
	pki := newMockPKI(t, "localhost")
	srv := startMockPGServer(t, mockPGConfig{
		authMode:  wire.AuthSASL,
		user:      "worker",
		password:  "race-safe-pw",
		tlsConfig: &tls.Config{Certificates: []tls.Certificate{pki.serverCert}},
	})
	dsn := fmt.Sprintf("postgres://worker:race-safe-pw@%s/db?sslmode=require", srv.addr)
	db, err := sql.Open(DriverName, dsn)
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	db.SetMaxOpenConns(8)
	db.SetMaxIdleConns(4)
	defer func() { _ = db.Close() }()

	ctx := context.Background()
	if err := db.PingContext(ctx); err != nil {
		t.Fatalf("PingContext: %v", err)
	}

	const workers = 16
	const iters = 15
	errCh := make(chan error, workers)
	var wg sync.WaitGroup

	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			for i := 0; i < iters; i++ {
				id := int32(workerID*100 + i)
				payload := []byte(fmt.Sprintf("p-%d-%d", workerID, i))

				if _, err := db.ExecContext(ctx,
					"INSERT INTO items VALUES ($1, $2, $3, $4, $5)",
					id, int64(id)*1000, fmt.Sprintf("name-%d", id), payload, i%2 == 0,
				); err != nil {
					errCh <- fmt.Errorf("worker %d insert: %w", workerID, err)
					return
				}

				stmt, err := db.PrepareContext(ctx, "SELECT ECHO")
				if err != nil {
					errCh <- fmt.Errorf("worker %d prepare: %w", workerID, err)
					return
				}
				var (
					got4 int32
					got8 int64
					gotS string
					gotB []byte
					gotZ bool
				)
				err = stmt.QueryRowContext(ctx, id, int64(id)+1, "echo", payload, true).Scan(&got4, &got8, &gotS, &gotB, &gotZ)
				_ = stmt.Close()
				if err != nil {
					errCh <- fmt.Errorf("worker %d stmt query: %w", workerID, err)
					return
				}
				if got4 != id || got8 != int64(id)+1 || gotS != "echo" || !slices.Equal(gotB, payload) || !gotZ {
					errCh <- fmt.Errorf("worker %d echo mismatch: %d %d %q %q %v", workerID, got4, got8, gotS, gotB, gotZ)
					return
				}

				tx, err := db.BeginTx(ctx, nil)
				if err != nil {
					errCh <- fmt.Errorf("worker %d BeginTx: %w", workerID, err)
					return
				}
				if i%2 == 0 {
					if err := tx.Commit(); err != nil {
						errCh <- fmt.Errorf("worker %d Commit: %w", workerID, err)
						return
					}
				} else {
					if err := tx.Rollback(); err != nil {
						errCh <- fmt.Errorf("worker %d Rollback: %w", workerID, err)
						return
					}
				}
			}
		}(w)
	}

	wg.Wait()
	close(errCh)
	for err := range errCh {
		if err != nil {
			t.Fatal(err)
		}
	}
}

type customValuer struct {
	val any
	err error
}

func (c customValuer) Value() (driver.Value, error) {
	return c.val, c.err
}

func TestDriverDirectInterfacesAndValuers(t *testing.T) {
	t.Parallel()
	srv := startMockPGServer(t, mockPGConfig{authMode: wire.AuthOK})
	dsn := fmt.Sprintf("postgres://postgres@%s/db?sslmode=disable", srv.addr)

	drv := &Driver{}
	rawConn, err := drv.Open(dsn)
	if err != nil {
		t.Fatalf("Driver.Open: %v", err)
	}
	defer func() { _ = rawConn.Close() }()

	c := rawConn.(*conn)
	if !c.IsValid() {
		t.Fatalf("expected newly opened conn IsValid() == true")
	}
	if err := c.ResetSession(context.Background()); err != nil {
		t.Fatalf("ResetSession on clean conn: %v", err)
	}

	// Verify NamedValueChecker handles Valuer, pointers, uint64 overflow, and named args.
	nv := driver.NamedValue{Ordinal: 1, Value: customValuer{val: "from-valuer"}}
	if err := c.CheckNamedValue(&nv); err != nil || nv.Value != "from-valuer" {
		t.Fatalf("Valuer CheckNamedValue = (%v, %v)", nv.Value, err)
	}
	sVal := "ptr-str"
	nv = driver.NamedValue{Ordinal: 1, Value: &sVal}
	if err := c.CheckNamedValue(&nv); err != nil || nv.Value != "ptr-str" {
		t.Fatalf("Ptr CheckNamedValue = (%v, %v)", nv.Value, err)
	}
	var nilPtr *int64
	nv = driver.NamedValue{Ordinal: 1, Value: nilPtr}
	if err := c.CheckNamedValue(&nv); err != nil || nv.Value != nil {
		t.Fatalf("Nil ptr CheckNamedValue = (%v, %v)", nv.Value, err)
	}
	nv = driver.NamedValue{Ordinal: 1, Value: uint64(math.MaxUint64)}
	if err := c.CheckNamedValue(&nv); !errors.Is(err, oids.ErrOverflow) {
		t.Fatalf("uint64 overflow CheckNamedValue err = %v, want ErrOverflow", err)
	}

	// Non-legacy Stmt Exec/Query + ErrBadConn after Close.
	st, err := rawConn.Prepare("SELECT ECHO")
	if err != nil {
		t.Fatalf("Conn.Prepare: %v", err)
	}
	rows, err := st.Query([]driver.Value{int64(5), int64(55), "hi", []byte{1}, true})
	if err != nil {
		t.Fatalf("Stmt.Query: %v", err)
	}
	dest := make([]driver.Value, 5)
	if err := rows.Next(dest); err != nil {
		t.Fatalf("Rows.Next: %v", err)
	}
	if dest[0] != int64(5) || dest[2] != "hi" || dest[4] != true {
		t.Fatalf("unexpected Stmt.Query row: %#v", dest)
	}
	_ = rows.Close()
	_ = st.Close()

	// TxFailed makes IsValid false and ResetSession return ErrBadConn.
	c.txStatus.Store(int32(wire.TxFailed))
	if c.IsValid() {
		t.Fatalf("expected IsValid() == false when TxFailed")
	}
	if err := c.ResetSession(context.Background()); !errors.Is(err, driver.ErrBadConn) {
		t.Fatalf("ResetSession in TxFailed = %v, want ErrBadConn", err)
	}
	c.txStatus.Store(int32(wire.TxIdle))

	if err := rawConn.Close(); err != nil {
		t.Fatalf("Conn.Close: %v", err)
	}
	if c.IsValid() {
		t.Fatalf("expected IsValid() == false after Close")
	}
	if err := c.ResetSession(context.Background()); !errors.Is(err, driver.ErrBadConn) {
		t.Fatalf("ResetSession after Close = %v, want ErrBadConn", err)
	}
	if err := c.Ping(context.Background()); !errors.Is(err, driver.ErrBadConn) {
		t.Fatalf("Ping after Close = %v, want ErrBadConn", err)
	}
}

func TestTxFinishWithInQueryOpenRows(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	for _, op := range []string{"rollback", "commit"} {
		op := op
		t.Run("direct_driver_"+op+"_while_rows_open", func(t *testing.T) {
			t.Parallel()
			srv := startMockPGServer(t, mockPGConfig{authMode: wire.AuthOK})
			dsn := fmt.Sprintf("postgres://postgres@%s/db?sslmode=disable", srv.addr)

			rawConn, err := (&Driver{}).Open(dsn)
			if err != nil {
				t.Fatalf("Driver.Open: %v", err)
			}
			defer func() { _ = rawConn.Close() }()
			c := rawConn.(*conn)

			tx, err := c.BeginTx(ctx, driver.TxOptions{})
			if err != nil {
				t.Fatalf("BeginTx: %v", err)
			}

			rows, err := c.QueryContext(ctx, "SELECT MANY_ROWS", nil)
			if err != nil {
				t.Fatalf("QueryContext: %v", err)
			}
			dest := make([]driver.Value, 1)
			if err := rows.Next(dest); err != nil {
				t.Fatalf("rows.Next: %v", err)
			}
			if !c.inQuery.Load() {
				t.Fatalf("expected c.inQuery == true before rows.Close")
			}
			beforeSimple := srv.simpleCount.Load()

			if op == "rollback" {
				err = tx.Rollback()
			} else {
				err = tx.Commit()
			}
			if !errors.Is(err, driver.ErrBadConn) {
				t.Fatalf("tx.%s while inQuery err = %v, want driver.ErrBadConn", op, err)
			}
			if c.IsValid() || !c.isBroken() {
				t.Fatalf("expected broken invalid conn after tx.%s during open rows", op)
			}
			if gotSimple := srv.simpleCount.Load(); gotSimple != beforeSimple {
				t.Fatalf("server simpleCount = %d, want %d (must not write %s while rows unread)", gotSimple, beforeSimple, op)
			}
			if err := rows.Close(); err != nil {
				t.Fatalf("rows.Close after bad tx finish: %v", err)
			}
			if c.inQuery.Load() {
				t.Fatalf("expected inQuery cleared after rows.Close")
			}
		})
	}

	t.Run("sql_tx_cancel_racing_rows_close_recovers_cleanly", func(t *testing.T) {
		t.Parallel()
		srv := startMockPGServer(t, mockPGConfig{authMode: wire.AuthOK})
		db, err := sql.Open(DriverName, fmt.Sprintf("postgres://postgres@%s/db?sslmode=disable", srv.addr))
		if err != nil {
			t.Fatalf("sql.Open: %v", err)
		}
		db.SetMaxOpenConns(1)
		defer func() { _ = db.Close() }()

		for i := 0; i < 10; i++ {
			txCtx, cancel := context.WithCancel(ctx)
			tx, err := db.BeginTx(txCtx, nil)
			if err != nil {
				cancel()
				t.Fatalf("iter %d BeginTx: %v", i, err)
			}
			rows, err := tx.QueryContext(ctx, "SELECT MANY_ROWS")
			if err != nil {
				cancel()
				_ = tx.Rollback()
				t.Fatalf("iter %d QueryContext: %v", i, err)
			}
			var n int32
			if rows.Next() {
				if err := rows.Scan(&n); err != nil {
					cancel()
					_ = rows.Close()
					_ = tx.Rollback()
					t.Fatalf("iter %d Scan: %v", i, err)
				}
			}

			var wg sync.WaitGroup
			wg.Add(2)
			go func() {
				defer wg.Done()
				cancel()
			}()
			go func() {
				defer wg.Done()
				_ = rows.Close()
			}()
			wg.Wait()
			_ = tx.Rollback()

			var one int32
			if err := db.QueryRowContext(ctx, "SELECT 1").Scan(&one); err != nil || one != 1 {
				t.Fatalf("iter %d follow-up SELECT 1 = (%d, %v), want (1, nil)", i, one, err)
			}
		}
	})
}

type mockDeadlineRaceConn struct {
	net.Conn
	failNextRead atomic.Bool
	clearErr     atomic.Bool
	closed       atomic.Bool
}

func (m *mockDeadlineRaceConn) Read(b []byte) (int, error) {
	if m.failNextRead.Swap(false) {
		return 0, &net.OpError{Op: "read", Net: "tcp", Err: os.ErrDeadlineExceeded}
	}
	return m.Conn.Read(b)
}

func (m *mockDeadlineRaceConn) SetDeadline(t time.Time) error {
	if t.IsZero() && m.clearErr.Load() {
		return errors.New("mock clear deadline failure")
	}
	return m.Conn.SetDeadline(t)
}

func (m *mockDeadlineRaceConn) Close() error {
	m.closed.Store(true)
	return m.Conn.Close()
}

func newPipeDriverConn(t *testing.T) (*conn, *wire.Reader, *wire.Writer, *mockDeadlineRaceConn, func()) {
	t.Helper()
	cliRaw, srvRaw := net.Pipe()
	wrapped := &mockDeadlineRaceConn{Conn: cliRaw}
	cfg, err := ParseDSN("postgres://postgres@localhost:5432/db?sslmode=disable")
	if err != nil {
		t.Fatalf("ParseDSN: %v", err)
	}
	c := &conn{
		netConn: wrapped,
		reader:  wire.NewReader(wrapped),
		writer:  wire.NewWriter(wrapped),
		cfg:     cfg,
		params:  make(map[string]string),
	}
	cleanup := func() {
		_ = cliRaw.Close()
		_ = srvRaw.Close()
	}
	return c, wire.NewReader(srvRaw), wire.NewWriter(srvRaw), wrapped, cleanup
}

func TestRowsDeadlineAndCloseFatalPGError(t *testing.T) {
	t.Parallel()

	t.Run("rows_deadline_race_next_and_skip_and_advance_and_close", func(t *testing.T) {
		t.Parallel()
		// Exercise Next, skipCurrentResultSet (NextResultSet), advanceAfterResultSet, and Close
		// when net.Conn surfaces os.ErrDeadlineExceeded before ctx.Err() flips non-nil.
		cases := []string{"next", "skip_rs", "advance_rs", "close"}
		for _, mode := range cases {
			t.Run(mode, func(t *testing.T) {
				t.Parallel()
				c, srvR, srvW, wrapped, cleanup := newPipeDriverConn(t)
				defer cleanup()

				srvDone := make(chan struct{})
				go func() {
					defer close(srvDone)
					msg, err := srvR.ReadFrontend()
					if err != nil {
						return
					}
					if _, ok := msg.(*wire.Query); !ok {
						return
					}
					_ = srvW.WriteBackend(&wire.RowDescription{
						Fields: []wire.FieldDescription{{Name: "n", TypeOID: uint32(oids.Int4), Format: wire.FormatText}},
					})
					if mode == "advance_rs" {
						_ = srvW.WriteBackend(&wire.CommandComplete{CommandTag: "SELECT 0"})
					}
					wrapped.failNextRead.Store(true)
				}()

				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				rows, err := c.QueryContext(ctx, "SELECT 1", nil)
				if err != nil {
					t.Fatalf("QueryContext: %v", err)
				}
				pgR := rows.(*pgRows)

				switch mode {
				case "next":
					dest := make([]driver.Value, 1)
					err = pgR.Next(dest)
				case "skip_rs":
					err = pgR.NextResultSet()
				case "advance_rs":
					dest := make([]driver.Value, 1)
					err = pgR.Next(dest)
				case "close":
					err = pgR.Close()
				}
				if !errors.Is(err, context.DeadlineExceeded) {
					t.Fatalf("%s err = %v, want context.DeadlineExceeded", mode, err)
				}
				if !c.isBroken() {
					t.Fatalf("%s expected conn marked bad", mode)
				}
				<-srvDone
			})
		}
	})
}

func TestRowsClosePreservesPGErrorAndStartupCancel(t *testing.T) {
	t.Parallel()

	for _, severity := range []string{"FATAL", "ERROR"} {
		t.Run("rows_close_pgerror_without_ready_"+severity, func(t *testing.T) {
			t.Parallel()
			cliRaw, srvRaw := net.Pipe()
			defer func() {
				_ = cliRaw.Close()
				_ = srvRaw.Close()
			}()
			cfg, err := ParseDSN("postgres://postgres@localhost:5432/db?sslmode=disable")
			if err != nil {
				t.Fatalf("ParseDSN: %v", err)
			}
			c := &conn{
				netConn: cliRaw,
				reader:  wire.NewReader(cliRaw),
				writer:  wire.NewWriter(cliRaw),
				cfg:     cfg,
				params:  make(map[string]string),
			}
			srvR := wire.NewReader(srvRaw)
			srvW := wire.NewWriter(srvRaw)

			srvDone := make(chan struct{})
			go func() {
				defer close(srvDone)
				if _, err := srvR.ReadFrontend(); err != nil {
					return
				}
				_ = srvW.WriteBackend(
					&wire.RowDescription{
						Fields: []wire.FieldDescription{{Name: "n", TypeOID: uint32(oids.Int4), Format: wire.FormatText}},
					},
					&wire.DataRow{Values: [][]byte{[]byte("42")}},
				)
				// Wait briefly until client reads first row, then send PGError and close without ReadyForQuery.
				time.Sleep(15 * time.Millisecond)
				_ = srvW.WriteBackend(&wire.PGError{
					Severity: severity,
					Code:     "57P01",
					Message:  "admin shutdown",
				})
				_ = srvRaw.Close()
			}()

			rows, err := c.QueryContext(context.Background(), "SELECT 1", nil)
			if err != nil {
				t.Fatalf("QueryContext: %v", err)
			}
			dest := make([]driver.Value, 1)
			if err := rows.Next(dest); err != nil {
				t.Fatalf("rows.Next: %v", err)
			}
			closeErr := rows.Close()
			var pgErr *wire.PGError
			if !errors.As(closeErr, &pgErr) || pgErr.Code != "57P01" {
				t.Fatalf("rows.Close() err = %v, want *wire.PGError(57P01)", closeErr)
			}
			if !c.isBroken() {
				t.Fatalf("expected broken conn after %s PGError without ReadyForQuery", severity)
			}
			<-srvDone
		})
	}

	t.Run("ctx_guard_end_marks_bad_on_clear_error_and_cancel", func(t *testing.T) {
		t.Parallel()
		c1, _, _, w1, cleanup1 := newPipeDriverConn(t)
		defer cleanup1()
		w1.clearErr.Store(true)

		g1, err := c1.beginCtxIO(context.Background())
		if err != nil {
			t.Fatalf("beginCtxIO: %v", err)
		}
		g1.hasDL = true
		if err := g1.end(); err == nil {
			t.Fatalf("expected SetDeadline clear error from guard.end()")
		}
		if !c1.isBroken() || !w1.closed.Load() {
			t.Fatalf("expected conn marked bad and closed when SetDeadline(zero) fails")
		}

		c2, _, _, w2, cleanup2 := newPipeDriverConn(t)
		defer cleanup2()
		cancelCtx, cancel := context.WithCancel(context.Background())
		g2, err := c2.beginCtxIO(cancelCtx)
		if err != nil {
			cancel()
			t.Fatalf("beginCtxIO: %v", err)
		}
		cancel()
		if err := g2.end(); !errors.Is(err, context.Canceled) {
			t.Fatalf("guard.end() err = %v, want context.Canceled", err)
		}
		if !c2.isBroken() || !w2.closed.Load() {
			t.Fatalf("expected conn marked bad and closed when ctx canceled")
		}
	})

	t.Run("startup_cancel_on_ready_for_query", func(t *testing.T) {
		t.Parallel()
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("net.Listen: %v", err)
		}
		defer func() { _ = ln.Close() }()

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		srvDone := make(chan struct{})
		go func() {
			defer close(srvDone)
			raw, err := ln.Accept()
			if err != nil {
				return
			}
			defer func() { _ = raw.Close() }()
			r := wire.NewReader(raw)
			w := wire.NewWriter(raw)
			if _, err := r.ReadStartup(); err != nil {
				return
			}
			_ = w.WriteBackend(&wire.AuthenticationOk{})
			cancel()
			// Small yield so AfterFunc races or runs alongside ReadyForQuery.
			time.Sleep(10 * time.Millisecond)
			_ = w.WriteBackend(&wire.ReadyForQuery{TxStatus: wire.TxIdle})
		}()

		connector, err := (&Driver{}).OpenConnector(fmt.Sprintf("postgres://postgres@%s/db?sslmode=disable", ln.Addr().String()))
		if err != nil {
			t.Fatalf("OpenConnector: %v", err)
		}
		connOut, err := connector.Connect(ctx)
		if !errors.Is(err, context.Canceled) {
			if connOut != nil {
				_ = connOut.Close()
			}
			t.Fatalf("Connect(canceled at ReadyForQuery) = (%v, %v), want context.Canceled", connOut, err)
		}
		<-srvDone
	})
}
