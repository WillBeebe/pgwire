package pg_test

import (
	"bytes"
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
	"encoding/base64"
	"errors"
	"fmt"
	"go/parser"
	"go/token"
	"math"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/WillBeebe/pgwire/auth"
	"github.com/WillBeebe/pgwire/cas"
	"github.com/WillBeebe/pgwire/cas/pg"
	"github.com/WillBeebe/pgwire/oids"
	"github.com/WillBeebe/pgwire/wire"
)

type fakeAuthMode string

const (
	authTrust     fakeAuthMode = "trust"
	authCleartext fakeAuthMode = "cleartext"
	authMD5       fakeAuthMode = "md5"
	authSCRAM     fakeAuthMode = "scram-sha-256"
)

type observedBatch struct {
	ConnID int64
	Tags   []byte
	Query  string
}

type fakeServerConfig struct {
	AuthMode            fakeAuthMode
	User                string
	Password            string
	Database            string
	TLSConfig           *tls.Config
	RequireEnsureSchema bool
	TamperSCRAMFinal    bool
	CloseOnError        bool
	ErrorInjector       func(op, key, query string) *wire.PGError
	DelayQuery          func(op, key string) time.Duration
}

type fakeRow struct {
	present    bool
	value      []byte
	version    uint64
	epoch      uint64
	updatedAt  time.Time
	leaseOwner string
	leaseToken string
	leaseExp   time.Time
	hasLease   bool
}

type fakePGServer struct {
	cfg      fakeServerConfig
	listener net.Listener

	mu         sync.Mutex
	closed     bool
	conns      map[net.Conn]struct{}
	tables     map[string]map[string]*fakeRow
	batches    []observedBatch
	nextConnID atomic.Int64
	totalConns atomic.Int64
	terminates atomic.Int64
	wg         sync.WaitGroup
}

func startFakePGServer(t *testing.T, cfg fakeServerConfig) *fakePGServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen fake pg: %v", err)
	}
	if cfg.AuthMode == "" {
		cfg.AuthMode = authTrust
	}
	srv := &fakePGServer{
		cfg:      cfg,
		listener: ln,
		conns:    make(map[net.Conn]struct{}),
		tables:   make(map[string]map[string]*fakeRow),
	}
	if !cfg.RequireEnsureSchema {
		srv.tables[normalizeTableName("cas_entries")] = make(map[string]*fakeRow)
	}

	srv.wg.Add(1)
	go srv.acceptLoop()
	t.Cleanup(func() {
		_ = srv.Close()
	})
	return srv
}

func (s *fakePGServer) Addr() string {
	return s.listener.Addr().String()
}

func (s *fakePGServer) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	err := s.listener.Close()
	for c := range s.conns {
		_ = c.Close()
	}
	s.mu.Unlock()
	s.wg.Wait()
	return err
}

func (s *fakePGServer) Batches() []observedBatch {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]observedBatch, len(s.batches))
	for i, b := range s.batches {
		out[i] = observedBatch{
			ConnID: b.ConnID,
			Tags:   slices.Clone(b.Tags),
			Query:  b.Query,
		}
	}
	return out
}

func (s *fakePGServer) ResetBatches() {
	s.mu.Lock()
	s.batches = nil
	s.mu.Unlock()
}

func (s *fakePGServer) waitTerminates(t *testing.T, want int64, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for s.terminates.Load() < want {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for server to observe >= %d Terminate frames (got %d)", want, s.terminates.Load())
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func (s *fakePGServer) acceptLoop() {
	defer s.wg.Done()
	for {
		c, err := s.listener.Accept()
		if err != nil {
			return
		}
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			_ = c.Close()
			return
		}
		s.conns[c] = struct{}{}
		s.mu.Unlock()

		s.totalConns.Add(1)
		connID := s.nextConnID.Add(1)
		s.wg.Add(1)
		go func(rawConn net.Conn, id int64) {
			defer s.wg.Done()
			activeConn := rawConn
			defer func() {
				s.mu.Lock()
				delete(s.conns, rawConn)
				delete(s.conns, activeConn)
				s.mu.Unlock()
				_ = activeConn.Close()
			}()
			s.serveConn(rawConn, &activeConn, id)
		}(c, connID)
	}
}

func (s *fakePGServer) serveConn(conn net.Conn, activeConn *net.Conn, connID int64) {
	rd := wire.NewReader(conn)
	wr := wire.NewWriter(conn)

	msg, err := rd.ReadStartup()
	if err != nil {
		return
	}

	if _, isSSL := msg.(*wire.SSLRequest); isSSL {
		if s.cfg.TLSConfig == nil {
			if err := wire.WriteSSLResponse(conn, false); err != nil {
				return
			}
		} else {
			if err := wire.WriteSSLResponse(conn, true); err != nil {
				return
			}
			tlsConn := tls.Server(conn, s.cfg.TLSConfig)
			if err := tlsConn.Handshake(); err != nil {
				return
			}
			conn = tlsConn
			*activeConn = tlsConn
			s.mu.Lock()
			s.conns[tlsConn] = struct{}{}
			s.mu.Unlock()
			rd = wire.NewReader(conn)
			wr = wire.NewWriter(conn)
		}
		msg, err = rd.ReadStartup()
		if err != nil {
			return
		}
	}

	startup, ok := msg.(*wire.StartupMessage)
	if !ok {
		return
	}

	user := startup.Parameters["user"]
	db := startup.Parameters["database"]
	if s.cfg.User != "" && user != s.cfg.User {
		_ = wr.WriteBackend(&wire.PGError{
			Severity: "FATAL",
			Code:     "28P01",
			Message:  fmt.Sprintf("password authentication failed for user %q", user),
		})
		return
	}
	if s.cfg.Database != "" && db != s.cfg.Database {
		_ = wr.WriteBackend(&wire.PGError{
			Severity: "FATAL",
			Code:     "3D000",
			Message:  fmt.Sprintf("database %q does not exist", db),
		})
		return
	}

	if !s.authenticateConn(rd, wr, user) {
		return
	}

	if err := wr.WriteBackend(
		&wire.AuthenticationOk{},
		&wire.ParameterStatus{Name: "server_version", Value: "16.0-fake"},
		&wire.ParameterStatus{Name: "client_encoding", Value: "UTF8"},
		&wire.ParameterStatus{Name: "TimeZone", Value: "UTC"},
		&wire.BackendKeyData{PID: int32(1000 + connID), SecretKey: int32(0x12345 + connID)},
		&wire.ReadyForQuery{TxStatus: wire.TxIdle},
	); err != nil {
		return
	}

	stmts := make(map[string]*wire.Parse)
	portals := make(map[string]*wire.Bind)
	var batchTags []byte
	var lastQuery string
	var pendingOut []wire.BackendMessage
	inError := false

	for {
		fmsg, err := rd.ReadFrontend()
		if err != nil {
			return
		}

		switch m := fmsg.(type) {
		case *wire.Terminate:
			s.terminates.Add(1)
			return

		case *wire.Parse:
			batchTags = append(batchTags, wire.TagParse)
			lastQuery = m.Query
			if !inError {
				stmts[m.Name] = m
				pendingOut = append(pendingOut, &wire.ParseComplete{})
			}

		case *wire.Bind:
			batchTags = append(batchTags, wire.TagBind)
			if !inError {
				if _, exists := stmts[m.PreparedStatement]; !exists {
					inError = true
					pendingOut = append(pendingOut, &wire.PGError{
						Severity: "ERROR",
						Code:     "26000",
						Message:  fmt.Sprintf("prepared statement %q does not exist", m.PreparedStatement),
					})
					continue
				}
				portals[m.DestinationPortal] = m
				pendingOut = append(pendingOut, &wire.BindComplete{})
			}

		case *wire.Describe:
			batchTags = append(batchTags, wire.TagDescribe)
			if !inError {
				pendingOut = append(pendingOut, &wire.NoData{})
			}

		case *wire.Execute:
			batchTags = append(batchTags, wire.TagExecute)
			if !inError {
				portal := portals[m.Portal]
				if portal == nil {
					inError = true
					pendingOut = append(pendingOut, &wire.PGError{
						Severity: "ERROR",
						Code:     "34000",
						Message:  fmt.Sprintf("portal %q does not exist", m.Portal),
					})
					continue
				}
				stmt := stmts[portal.PreparedStatement]
				outMsgs, pgErr := s.executeSQL(stmt, portal)
				if pgErr != nil {
					inError = true
					pendingOut = append(pendingOut, pgErr)
					if s.cfg.CloseOnError ||
						strings.EqualFold(pgErr.Severity, "FATAL") ||
						strings.EqualFold(pgErr.SeverityUnlocalized, "FATAL") ||
						strings.EqualFold(pgErr.Severity, "PANIC") ||
						strings.EqualFold(pgErr.SeverityUnlocalized, "PANIC") {
						_ = wr.WriteBackend(pendingOut...)
						return
					}
				} else {
					pendingOut = append(pendingOut, outMsgs...)
				}
			}

		case *wire.Flush:
			batchTags = append(batchTags, wire.TagFlush)
			if len(pendingOut) > 0 {
				if err := wr.WriteBackend(pendingOut...); err != nil {
					return
				}
				pendingOut = nil
			}

		case *wire.Sync:
			batchTags = append(batchTags, wire.TagSync)
			s.mu.Lock()
			s.batches = append(s.batches, observedBatch{
				ConnID: connID,
				Tags:   slices.Clone(batchTags),
				Query:  lastQuery,
			})
			s.mu.Unlock()
			batchTags = nil
			lastQuery = ""

			pendingOut = append(pendingOut, &wire.ReadyForQuery{TxStatus: wire.TxIdle})
			if err := wr.WriteBackend(pendingOut...); err != nil {
				return
			}
			pendingOut = nil
			inError = false

		case *wire.Query:
			batchTags = append(batchTags, wire.TagQuery)
			s.mu.Lock()
			s.batches = append(s.batches, observedBatch{
				ConnID: connID,
				Tags:   slices.Clone(batchTags),
				Query:  m.Query,
			})
			s.mu.Unlock()
			batchTags = nil

			outMsgs, pgErr := s.executeSQL(&wire.Parse{Query: m.Query}, &wire.Bind{})
			if pgErr != nil {
				outMsgs = []wire.BackendMessage{pgErr}
			}
			outMsgs = append(outMsgs, &wire.ReadyForQuery{TxStatus: wire.TxIdle})
			if err := wr.WriteBackend(outMsgs...); err != nil {
				return
			}
		}
	}
}

func (s *fakePGServer) authenticateConn(rd *wire.Reader, wr *wire.Writer, user string) bool {
	switch s.cfg.AuthMode {
	case authTrust:
		return true

	case authCleartext:
		if err := wr.WriteBackend(&wire.AuthenticationCleartextPassword{}); err != nil {
			return false
		}
		rd.SetAuthMode(wire.AuthModePassword)
		msg, err := rd.ReadFrontend()
		if err != nil {
			return false
		}
		pw, ok := msg.(*wire.PasswordMessage)
		if !ok || pw.Password != s.cfg.Password {
			_ = wr.WriteBackend(&wire.PGError{
				Severity: "FATAL",
				Code:     "28P01",
				Message:  "password authentication failed",
			})
			return false
		}
		return true

	case authMD5:
		var salt [4]byte
		if _, err := rand.Read(salt[:]); err != nil {
			return false
		}
		if err := wr.WriteBackend(&wire.AuthenticationMD5Password{Salt: salt}); err != nil {
			return false
		}
		rd.SetAuthMode(wire.AuthModePassword)
		msg, err := rd.ReadFrontend()
		if err != nil {
			return false
		}
		pw, ok := msg.(*wire.PasswordMessage)
		want := auth.MD5Password(user, s.cfg.Password, salt)
		if !ok || subtle.ConstantTimeCompare([]byte(pw.Password), []byte(want)) != 1 {
			_ = wr.WriteBackend(&wire.PGError{
				Severity: "FATAL",
				Code:     "28P01",
				Message:  "password authentication failed",
			})
			return false
		}
		return true

	case authSCRAM:
		if err := wr.WriteBackend(&wire.AuthenticationSASL{
			Mechanisms: []string{auth.MechanismSCRAMSHA256},
		}); err != nil {
			return false
		}
		rd.SetAuthMode(wire.AuthModeSASLInitial)
		initMsg, err := rd.ReadFrontend()
		if err != nil {
			return false
		}
		saslInit, ok := initMsg.(*wire.SASLInitialResponse)
		if !ok || saslInit.Mechanism != auth.MechanismSCRAMSHA256 {
			_ = wr.WriteBackend(&wire.PGError{Severity: "FATAL", Code: "28000", Message: "unsupported SASL mechanism"})
			return false
		}
		clientFirst := string(saslInit.Data)
		if !strings.HasPrefix(clientFirst, "n,,") {
			_ = wr.WriteBackend(&wire.PGError{Severity: "FATAL", Code: "28P01", Message: "invalid SCRAM GS2 header"})
			return false
		}
		clientFirstBare := strings.TrimPrefix(clientFirst, "n,,")
		attrs := parseSCRAMAttrsTest(clientFirstBare)
		clientNonce := attrs['r']
		if clientNonce == "" {
			_ = wr.WriteBackend(&wire.PGError{Severity: "FATAL", Code: "28P01", Message: "missing SCRAM client nonce"})
			return false
		}

		var srvNonceRaw [18]byte
		var salt [16]byte
		if _, err := rand.Read(srvNonceRaw[:]); err != nil {
			return false
		}
		if _, err := rand.Read(salt[:]); err != nil {
			return false
		}
		combinedNonce := clientNonce + base64.StdEncoding.EncodeToString(srvNonceRaw[:])
		const iterations = 4096
		serverFirst := fmt.Sprintf("r=%s,s=%s,i=%d", combinedNonce, base64.StdEncoding.EncodeToString(salt[:]), iterations)

		if err := wr.WriteBackend(&wire.AuthenticationSASLContinue{Data: []byte(serverFirst)}); err != nil {
			return false
		}

		rd.SetAuthMode(wire.AuthModeSASL)
		respMsg, err := rd.ReadFrontend()
		if err != nil {
			return false
		}
		saslResp, ok := respMsg.(*wire.SASLResponse)
		if !ok {
			return false
		}
		clientFinal := string(saslResp.Data)
		idx := strings.LastIndex(clientFinal, ",p=")
		if idx < 0 {
			_ = wr.WriteBackend(&wire.PGError{Severity: "FATAL", Code: "28P01", Message: "missing SCRAM proof"})
			return false
		}
		clientFinalWithoutProof := clientFinal[:idx]
		proofB64 := clientFinal[idx+3:]
		finalAttrs := parseSCRAMAttrsTest(clientFinalWithoutProof)
		if finalAttrs['c'] != "biws" || finalAttrs['r'] != combinedNonce {
			_ = wr.WriteBackend(&wire.PGError{Severity: "FATAL", Code: "28P01", Message: "SCRAM binding mismatch"})
			return false
		}
		clientProof, err := base64.StdEncoding.DecodeString(proofB64)
		if err != nil {
			return false
		}

		preppedPass, err := auth.SASLPrep(s.cfg.Password)
		if err != nil {
			return false
		}
		saltedPass, err := auth.PBKDF2SHA256([]byte(preppedPass), salt[:], iterations, sha256.Size)
		if err != nil {
			return false
		}
		clientKey := hmacSHA256Test(saltedPass, []byte("Client Key"))
		storedKey := sha256.Sum256(clientKey)
		authMsg := clientFirstBare + "," + serverFirst + "," + clientFinalWithoutProof
		clientSig := hmacSHA256Test(storedKey[:], []byte(authMsg))
		if len(clientProof) != len(clientSig) {
			_ = wr.WriteBackend(&wire.AuthenticationSASLFinal{Data: []byte("e=invalid-proof")})
			return false
		}
		recoveredKey := make([]byte, len(clientKey))
		for i := range clientKey {
			recoveredKey[i] = clientProof[i] ^ clientSig[i]
		}
		recoveredStored := sha256.Sum256(recoveredKey)
		if subtle.ConstantTimeCompare(recoveredStored[:], storedKey[:]) != 1 {
			_ = wr.WriteBackend(&wire.AuthenticationSASLFinal{Data: []byte("e=invalid-proof")})
			_ = wr.WriteBackend(&wire.PGError{
				Severity: "FATAL",
				Code:     "28P01",
				Message:  "SCRAM password authentication failed",
			})
			return false
		}

		serverKey := hmacSHA256Test(saltedPass, []byte("Server Key"))
		serverSig := hmacSHA256Test(serverKey, []byte(authMsg))
		if s.cfg.TamperSCRAMFinal {
			serverSig[0] ^= 0xff
		}
		if err := wr.WriteBackend(&wire.AuthenticationSASLFinal{
			Data: []byte("v=" + base64.StdEncoding.EncodeToString(serverSig)),
		}); err != nil {
			return false
		}
		return true

	default:
		return false
	}
}

func (s *fakePGServer) executeSQL(stmt *wire.Parse, bind *wire.Bind) ([]wire.BackendMessage, *wire.PGError) {
	q := strings.TrimSpace(stmt.Query)

	// 1. DDL: CREATE TABLE IF NOT EXISTS <table> (...)
	if strings.HasPrefix(q, "CREATE TABLE IF NOT EXISTS ") {
		rest := strings.TrimPrefix(q, "CREATE TABLE IF NOT EXISTS ")
		idx := strings.IndexByte(rest, '(')
		if idx < 0 {
			return nil, &wire.PGError{Severity: "ERROR", Code: "42601", Message: "malformed CREATE TABLE"}
		}
		tbl := normalizeTableName(rest[:idx])
		if s.cfg.ErrorInjector != nil {
			if pgErr := s.cfg.ErrorInjector("ddl", "", q); pgErr != nil {
				return nil, pgErr
			}
		}
		s.mu.Lock()
		if _, ok := s.tables[tbl]; !ok {
			s.tables[tbl] = make(map[string]*fakeRow)
		}
		s.mu.Unlock()
		return []wire.BackendMessage{&wire.CommandComplete{CommandTag: "CREATE TABLE"}}, nil
	}

	// 2. Get / BatchGet: SELECT key, value, version, epoch, updated_at FROM <table> WHERE ...
	if strings.HasPrefix(q, "SELECT key, value, version, epoch, updated_at FROM ") {
		rest := strings.TrimPrefix(q, "SELECT key, value, version, epoch, updated_at FROM ")
		whereIdx := strings.Index(rest, " WHERE ")
		if whereIdx < 0 {
			return nil, &wire.PGError{Severity: "ERROR", Code: "42601", Message: "missing WHERE"}
		}
		tbl := normalizeTableName(rest[:whereIdx])
		whereClause := rest[whereIdx+len(" WHERE "):]

		if strings.HasPrefix(whereClause, "key = $1") {
			if len(bind.Parameters) != 1 {
				return nil, &wire.PGError{Severity: "ERROR", Code: "08P01", Message: "Get expects 1 param"}
			}
			key, err := oids.DecodeText(bind.Parameters[0], paramFormatAt(bind, 0))
			if err != nil {
				return nil, &wire.PGError{Severity: "ERROR", Code: "22023", Message: err.Error()}
			}
			if s.cfg.DelayQuery != nil {
				if d := s.cfg.DelayQuery("get", key); d > 0 {
					time.Sleep(d)
				}
			}
			if s.cfg.ErrorInjector != nil {
				if pgErr := s.cfg.ErrorInjector("get", key, q); pgErr != nil {
					return nil, pgErr
				}
			}

			s.mu.Lock()
			tblMap, exists := s.tables[tbl]
			if !exists {
				s.mu.Unlock()
				return nil, &wire.PGError{Severity: "ERROR", Code: "42P01", Message: fmt.Sprintf("relation %q does not exist", tbl)}
			}
			row := tblMap[key]
			var msgs []wire.BackendMessage
			if row != nil && row.present {
				dr, err := encodeEntryDataRow(key, row, bind)
				if err != nil {
					s.mu.Unlock()
					return nil, &wire.PGError{Severity: "ERROR", Code: "XX000", Message: err.Error()}
				}
				msgs = append(msgs, dr, &wire.CommandComplete{CommandTag: "SELECT 1"})
			} else {
				msgs = append(msgs, &wire.CommandComplete{CommandTag: "SELECT 0"})
			}
			s.mu.Unlock()
			return msgs, nil
		}

		if strings.HasPrefix(whereClause, "present = TRUE AND key IN (") {
			keys := make([]string, len(bind.Parameters))
			for i := range bind.Parameters {
				k, err := oids.DecodeText(bind.Parameters[i], paramFormatAt(bind, i))
				if err != nil {
					return nil, &wire.PGError{Severity: "ERROR", Code: "22023", Message: err.Error()}
				}
				keys[i] = k
			}
			if s.cfg.ErrorInjector != nil {
				if pgErr := s.cfg.ErrorInjector("batch_get", "", q); pgErr != nil {
					return nil, pgErr
				}
			}

			s.mu.Lock()
			tblMap, exists := s.tables[tbl]
			if !exists {
				s.mu.Unlock()
				return nil, &wire.PGError{Severity: "ERROR", Code: "42P01", Message: fmt.Sprintf("relation %q does not exist", tbl)}
			}
			seen := make(map[string]struct{}, len(keys))
			var msgs []wire.BackendMessage
			count := 0
			for _, k := range keys {
				if _, dup := seen[k]; dup {
					continue
				}
				seen[k] = struct{}{}
				row := tblMap[k]
				if row != nil && row.present {
					dr, err := encodeEntryDataRow(k, row, bind)
					if err != nil {
						s.mu.Unlock()
						return nil, &wire.PGError{Severity: "ERROR", Code: "XX000", Message: err.Error()}
					}
					msgs = append(msgs, dr)
					count++
				}
			}
			s.mu.Unlock()
			msgs = append(msgs, &wire.CommandComplete{CommandTag: fmt.Sprintf("SELECT %d", count)})
			return msgs, nil
		}
	}

	// 3. CompareAndSwap CTE: WITH cur AS ( ... FROM <table> ... FOR UPDATE ) ...
	if strings.HasPrefix(q, "WITH") && strings.Contains(q, "FOR UPDATE") && strings.Contains(q, "chk.status") {
		tbl, ok := extractTableBetween(q, "FROM ", "\n    WHERE key = $1")
		if !ok {
			return nil, &wire.PGError{Severity: "ERROR", Code: "42601", Message: "malformed CAS SQL"}
		}
		if len(bind.Parameters) != 5 {
			return nil, &wire.PGError{Severity: "ERROR", Code: "08P01", Message: "CAS expects 5 params"}
		}
		key, err := oids.DecodeText(bind.Parameters[0], paramFormatAt(bind, 0))
		if err != nil {
			return nil, &wire.PGError{Severity: "ERROR", Code: "22023", Message: err.Error()}
		}
		var val []byte
		if bind.Parameters[1] != nil {
			val, err = oids.DecodeBytea(bind.Parameters[1], paramFormatAt(bind, 1))
			if err != nil {
				return nil, &wire.PGError{Severity: "ERROR", Code: "22023", Message: err.Error()}
			}
		}
		expectedVer, err := oids.DecodeInt8(bind.Parameters[2], paramFormatAt(bind, 2))
		if err != nil {
			return nil, &wire.PGError{Severity: "ERROR", Code: "22023", Message: err.Error()}
		}
		leaseToken, err := oids.DecodeText(bind.Parameters[3], paramFormatAt(bind, 3))
		if err != nil {
			return nil, &wire.PGError{Severity: "ERROR", Code: "22023", Message: err.Error()}
		}
		fenceEpoch, err := oids.DecodeInt8(bind.Parameters[4], paramFormatAt(bind, 4))
		if err != nil {
			return nil, &wire.PGError{Severity: "ERROR", Code: "22023", Message: err.Error()}
		}
		if s.cfg.DelayQuery != nil {
			if d := s.cfg.DelayQuery("cas", key); d > 0 {
				time.Sleep(d)
			}
		}
		if s.cfg.ErrorInjector != nil {
			if pgErr := s.cfg.ErrorInjector("cas", key, q); pgErr != nil {
				return nil, pgErr
			}
		}

		s.mu.Lock()
		tblMap, exists := s.tables[tbl]
		if !exists {
			s.mu.Unlock()
			return nil, &wire.PGError{Severity: "ERROR", Code: "42P01", Message: fmt.Sprintf("relation %q does not exist", tbl)}
		}

		now := time.Now().UTC()
		row := tblMap[key]
		status := "ok"
		var nextEpoch uint64

		if row != nil {
			switch {
			case fenceEpoch > 0 && uint64(fenceEpoch) < row.epoch:
				status = "fenced"
			case fenceEpoch == 0 && leaseToken == "" && row.epoch > 0:
				status = "fenced"
			case row.hasLease && (leaseToken == "" || leaseToken != row.leaseToken):
				status = "invalid_lease"
			case row.hasLease && !now.Before(row.leaseExp):
				status = "invalid_lease"
			case row.hasLease && fenceEpoch > 0 && uint64(fenceEpoch) != row.epoch:
				status = "invalid_lease"
			case !row.hasLease && leaseToken != "":
				status = "invalid_lease"
			default:
				currVer := uint64(0)
				if row.present {
					currVer = row.version
				}
				if expectedVer < 0 || currVer != uint64(expectedVer) || (row.present && row.version >= math.MaxInt64) {
					status = "cas_mismatch"
				} else {
					if row.hasLease {
						nextEpoch = row.epoch
					} else if fenceEpoch > 0 {
						nextEpoch = uint64(fenceEpoch)
					} else {
						nextEpoch = row.epoch
					}
					row.present = true
					row.value = cas.CloneBytes(val)
					row.version = currVer + 1
					row.epoch = nextEpoch
					if now.Before(row.updatedAt) {
						now = row.updatedAt
					}
					row.updatedAt = now
				}
			}
		} else {
			switch {
			case leaseToken != "":
				status = "invalid_lease"
			case expectedVer != 0:
				status = "cas_mismatch"
			default:
				row = &fakeRow{
					present:   true,
					value:     cas.CloneBytes(val),
					version:   1,
					epoch:     uint64(fenceEpoch),
					updatedAt: now,
				}
				tblMap[key] = row
			}
		}

		dr, err := encodeCASStatusDataRow(status, key, row, bind)
		s.mu.Unlock()
		if err != nil {
			return nil, &wire.PGError{Severity: "ERROR", Code: "XX000", Message: err.Error()}
		}
		return []wire.BackendMessage{dr, &wire.CommandComplete{CommandTag: "SELECT 1"}}, nil
	}

	// 4. FenceLease: INSERT INTO <table> ... ON CONFLICT (key) DO UPDATE ...
	if strings.HasPrefix(q, "INSERT INTO ") && strings.Contains(q, "ON CONFLICT (key) DO UPDATE") {
		tbl, ok := extractTableBetween(q, "INSERT INTO ", " (key,")
		if !ok {
			return nil, &wire.PGError{Severity: "ERROR", Code: "42601", Message: "malformed FenceLease SQL"}
		}
		if len(bind.Parameters) != 5 {
			return nil, &wire.PGError{Severity: "ERROR", Code: "08P01", Message: "FenceLease expects 5 params"}
		}
		key, err := oids.DecodeText(bind.Parameters[0], paramFormatAt(bind, 0))
		if err != nil {
			return nil, &wire.PGError{Severity: "ERROR", Code: "22023", Message: err.Error()}
		}
		owner, err := oids.DecodeText(bind.Parameters[1], paramFormatAt(bind, 1))
		if err != nil {
			return nil, &wire.PGError{Severity: "ERROR", Code: "22023", Message: err.Error()}
		}
		token, err := oids.DecodeText(bind.Parameters[2], paramFormatAt(bind, 2))
		if err != nil {
			return nil, &wire.PGError{Severity: "ERROR", Code: "22023", Message: err.Error()}
		}
		minEpoch, err := oids.DecodeInt8(bind.Parameters[3], paramFormatAt(bind, 3))
		if err != nil {
			return nil, &wire.PGError{Severity: "ERROR", Code: "22023", Message: err.Error()}
		}
		ttlMicros, err := oids.DecodeInt8(bind.Parameters[4], paramFormatAt(bind, 4))
		if err != nil {
			return nil, &wire.PGError{Severity: "ERROR", Code: "22023", Message: err.Error()}
		}
		if s.cfg.ErrorInjector != nil {
			if pgErr := s.cfg.ErrorInjector("fence", key, q); pgErr != nil {
				return nil, pgErr
			}
		}

		s.mu.Lock()
		tblMap, exists := s.tables[tbl]
		if !exists {
			s.mu.Unlock()
			return nil, &wire.PGError{Severity: "ERROR", Code: "42P01", Message: fmt.Sprintf("relation %q does not exist", tbl)}
		}
		now := time.Now().UTC()
		exp := now.Add(time.Duration(ttlMicros) * time.Microsecond)

		row := tblMap[key]
		if row != nil && row.epoch >= math.MaxInt64 {
			s.mu.Unlock()
			return []wire.BackendMessage{&wire.CommandComplete{CommandTag: "INSERT 0 0"}}, nil
		}

		var nextEpoch uint64 = 1
		if row != nil {
			nextEpoch = row.epoch + 1
		}
		if minEpoch > 0 && uint64(minEpoch) > nextEpoch {
			nextEpoch = uint64(minEpoch)
		}

		if row == nil {
			row = &fakeRow{
				present:   false,
				updatedAt: now,
			}
			tblMap[key] = row
		}
		row.epoch = nextEpoch
		row.leaseOwner = owner
		row.leaseToken = token
		row.leaseExp = exp
		row.hasLease = true

		dr, err := encodeLeaseDataRow(key, row, bind)
		s.mu.Unlock()
		if err != nil {
			return nil, &wire.PGError{Severity: "ERROR", Code: "XX000", Message: err.Error()}
		}
		return []wire.BackendMessage{dr, &wire.CommandComplete{CommandTag: "INSERT 0 1"}}, nil
	}

	return nil, &wire.PGError{
		Severity: "ERROR",
		Code:     "42601",
		Message:  fmt.Sprintf("unsupported SQL query: %s", q),
	}
}

func encodeEntryDataRow(key string, row *fakeRow, bind *wire.Bind) (*wire.DataRow, error) {
	kEnc, err := oids.EncodeText(key, resultFormatAt(bind, 0))
	if err != nil {
		return nil, err
	}
	vEnc, err := oids.EncodeBytea(row.value, resultFormatAt(bind, 1))
	if err != nil {
		return nil, err
	}
	verEnc, err := oids.EncodeInt8(int64(row.version), resultFormatAt(bind, 2))
	if err != nil {
		return nil, err
	}
	epEnc, err := oids.EncodeInt8(int64(row.epoch), resultFormatAt(bind, 3))
	if err != nil {
		return nil, err
	}
	tsEnc, err := oids.EncodeTimestamptz(row.updatedAt, resultFormatAt(bind, 4))
	if err != nil {
		return nil, err
	}
	return &wire.DataRow{Values: [][]byte{kEnc, vEnc, verEnc, epEnc, tsEnc}}, nil
}

func encodeCASStatusDataRow(status, key string, row *fakeRow, bind *wire.Bind) (*wire.DataRow, error) {
	stEnc, err := oids.EncodeText(status, resultFormatAt(bind, 0))
	if err != nil {
		return nil, err
	}
	if status != "ok" {
		return &wire.DataRow{Values: [][]byte{stEnc, nil, nil, nil, nil, nil}}, nil
	}
	kEnc, err := oids.EncodeText(key, resultFormatAt(bind, 1))
	if err != nil {
		return nil, err
	}
	vEnc, err := oids.EncodeBytea(row.value, resultFormatAt(bind, 2))
	if err != nil {
		return nil, err
	}
	verEnc, err := oids.EncodeInt8(int64(row.version), resultFormatAt(bind, 3))
	if err != nil {
		return nil, err
	}
	epEnc, err := oids.EncodeInt8(int64(row.epoch), resultFormatAt(bind, 4))
	if err != nil {
		return nil, err
	}
	tsEnc, err := oids.EncodeTimestamptz(row.updatedAt, resultFormatAt(bind, 5))
	if err != nil {
		return nil, err
	}
	return &wire.DataRow{Values: [][]byte{stEnc, kEnc, vEnc, verEnc, epEnc, tsEnc}}, nil
}

func encodeLeaseDataRow(key string, row *fakeRow, bind *wire.Bind) (*wire.DataRow, error) {
	kEnc, err := oids.EncodeText(key, resultFormatAt(bind, 0))
	if err != nil {
		return nil, err
	}
	oEnc, err := oids.EncodeText(row.leaseOwner, resultFormatAt(bind, 1))
	if err != nil {
		return nil, err
	}
	epEnc, err := oids.EncodeInt8(int64(row.epoch), resultFormatAt(bind, 2))
	if err != nil {
		return nil, err
	}
	tokEnc, err := oids.EncodeText(row.leaseToken, resultFormatAt(bind, 3))
	if err != nil {
		return nil, err
	}
	expEnc, err := oids.EncodeTimestamptz(row.leaseExp, resultFormatAt(bind, 4))
	if err != nil {
		return nil, err
	}
	return &wire.DataRow{Values: [][]byte{kEnc, oEnc, epEnc, tokEnc, expEnc}}, nil
}

func paramFormatAt(bind *wire.Bind, idx int) oids.Format {
	if len(bind.ParameterFormatCodes) == 0 {
		return oids.FormatText
	}
	if len(bind.ParameterFormatCodes) == 1 {
		return oids.Format(bind.ParameterFormatCodes[0])
	}
	if idx < len(bind.ParameterFormatCodes) {
		return oids.Format(bind.ParameterFormatCodes[idx])
	}
	return oids.FormatText
}

func resultFormatAt(bind *wire.Bind, idx int) oids.Format {
	if len(bind.ResultFormatCodes) == 0 {
		return oids.FormatText
	}
	if len(bind.ResultFormatCodes) == 1 {
		return oids.Format(bind.ResultFormatCodes[0])
	}
	if idx < len(bind.ResultFormatCodes) {
		return oids.Format(bind.ResultFormatCodes[idx])
	}
	return oids.FormatText
}

func normalizeTableName(raw string) string {
	s := strings.TrimSpace(raw)
	parts := strings.Split(s, ".")
	for i, p := range parts {
		p = strings.TrimSpace(p)
		if len(p) >= 2 && p[0] == '"' && p[len(p)-1] == '"' {
			p = strings.ReplaceAll(p[1:len(p)-1], `""`, `"`)
		}
		parts[i] = p
	}
	return strings.Join(parts, ".")
}

func extractTableBetween(s, prefix, suffix string) (string, bool) {
	start := strings.Index(s, prefix)
	if start < 0 {
		return "", false
	}
	rest := s[start+len(prefix):]
	end := strings.Index(rest, suffix)
	if end < 0 {
		return "", false
	}
	return normalizeTableName(rest[:end]), true
}

func parseSCRAMAttrsTest(s string) map[byte]string {
	out := make(map[byte]string)
	for _, part := range strings.Split(s, ",") {
		k, v, ok := strings.Cut(part, "=")
		if ok && len(k) == 1 {
			out[k[0]] = v
		}
	}
	return out
}

func hmacSHA256Test(key, data []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(data)
	return mac.Sum(nil)
}

// rttTrackerConn wraps a net.Conn and tracks write calls and Write->Read RTTs.
type rttTrackerConn struct {
	net.Conn
	mu        sync.Mutex
	lastWasWr bool
	rtts      int
	writes    int
	reads     int
}

func (c *rttTrackerConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	if !c.lastWasWr {
		c.rtts++
		c.lastWasWr = true
	}
	c.writes++
	c.mu.Unlock()
	return c.Conn.Write(p)
}

func (c *rttTrackerConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.mu.Lock()
	c.lastWasWr = false
	c.reads++
	c.mu.Unlock()
	return n, err
}

func (c *rttTrackerConn) Reset() {
	c.mu.Lock()
	c.rtts = 0
	c.writes = 0
	c.reads = 0
	c.lastWasWr = false
	c.mu.Unlock()
}

func (c *rttTrackerConn) Stats() (rtts, writes, reads int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.rtts, c.writes, c.reads
}

type testCertBundle struct {
	rootPool  *x509.CertPool
	serverTLS *tls.Config
}

func makeTestCertBundle(t *testing.T, dnsName string) testCertBundle {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "pgwire-test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create CA cert: %v", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("parse CA cert: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(caCert)

	srvKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate server key: %v", err)
	}
	srvTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: dnsName},
		DNSNames:     []string{dnsName},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, caCert, &srvKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create server cert: %v", err)
	}
	tlsCert := tls.Certificate{
		Certificate: [][]byte{srvDER, caDER},
		PrivateKey:  srvKey,
	}
	return testCertBundle{
		rootPool: pool,
		serverTLS: &tls.Config{
			Certificates: []tls.Certificate{tlsCert},
			MinVersion:   tls.VersionTLS12,
		},
	}
}

func TestRunStoreConformance(t *testing.T) {
	certs := makeTestCertBundle(t, "cas.pgwire.test")

	cas.RunStoreConformance(t, func(t *testing.T) cas.Store {
		t.Helper()
		srv := startFakePGServer(t, fakeServerConfig{
			AuthMode:            authSCRAM,
			User:                "casuser",
			Password:            "s3cr3t-p@ss",
			Database:            "casdb",
			TLSConfig:           certs.serverTLS,
			RequireEnsureSchema: true,
		})

		store, err := pg.Open(context.Background(), pg.Config{
			Addr:     srv.Addr(),
			User:     "casuser",
			Password: "s3cr3t-p@ss",
			Database: "casdb",
			SSLMode:  auth.SSLVerifyFull,
			TLSConfig: &tls.Config{
				RootCAs:    certs.rootPool,
				ServerName: "cas.pgwire.test",
			},
			MaxConns: 8,
		})
		if err != nil {
			t.Fatalf("pg.Open err = %v", err)
		}
		if err := store.EnsureSchema(context.Background()); err != nil {
			_ = store.Close()
			t.Fatalf("EnsureSchema err = %v", err)
		}
		t.Cleanup(func() {
			_ = store.Close()
		})
		return store
	})
}

func TestSingleRTTOperations(t *testing.T) {
	certs := makeTestCertBundle(t, "rtt.pgwire.test")

	for _, useTLS := range []bool{false, true} {
		name := "plaintext"
		sslMode := auth.SSLDisable
		var srvTLS *tls.Config
		var cliTLS *tls.Config
		if useTLS {
			name = "tls_scram"
			sslMode = auth.SSLVerifyFull
			srvTLS = certs.serverTLS
			cliTLS = &tls.Config{
				RootCAs:    certs.rootPool,
				ServerName: "rtt.pgwire.test",
			}
		}

		t.Run(name, func(t *testing.T) {
			srv := startFakePGServer(t, fakeServerConfig{
				AuthMode:            authSCRAM,
				User:                "bench",
				Password:            "pw-123",
				Database:            "db",
				TLSConfig:           srvTLS,
				RequireEnsureSchema: true,
			})

			var trackedMu sync.Mutex
			var tracked []*rttTrackerConn
			store, err := pg.Open(context.Background(), pg.Config{
				Addr:      srv.Addr(),
				User:      "bench",
				Password:  "pw-123",
				Database:  "db",
				SSLMode:   sslMode,
				TLSConfig: cliTLS,
				MaxConns:  1,
				DialContext: func(ctx context.Context, addr string) (net.Conn, error) {
					var d net.Dialer
					raw, err := d.DialContext(ctx, "tcp", addr)
					if err != nil {
						return nil, err
					}
					tc := &rttTrackerConn{Conn: raw}
					trackedMu.Lock()
					tracked = append(tracked, tc)
					trackedMu.Unlock()
					return tc, nil
				},
			})
			if err != nil {
				t.Fatalf("pg.Open err = %v", err)
			}
			defer func() { _ = store.Close() }()

			trackedMu.Lock()
			if len(tracked) != 1 {
				trackedMu.Unlock()
				t.Fatalf("expected 1 warmed conn after Open, got %d", len(tracked))
			}
			tc := tracked[0]
			trackedMu.Unlock()

			wantPipeline := []byte{wire.TagParse, wire.TagBind, wire.TagExecute, wire.TagSync}
			assertSingleRTT := func(opName string, fn func()) {
				t.Helper()
				tc.Reset()
				srv.ResetBatches()
				fn()
				rtts, writes, _ := tc.Stats()
				if rtts != 1 || writes != 1 {
					t.Fatalf("%s: got rtts=%d writes=%d, want rtts=1 writes=1", opName, rtts, writes)
				}
				batches := srv.Batches()
				if len(batches) != 1 {
					t.Fatalf("%s: server observed %d batches, want 1", opName, len(batches))
				}
				if !bytes.Equal(batches[0].Tags, wantPipeline) {
					t.Fatalf("%s: server batch tags = %q, want %q", opName, batches[0].Tags, wantPipeline)
				}
			}

			ctx := context.Background()

			// EnsureSchema runs in 1 RTT.
			assertSingleRTT("EnsureSchema", func() {
				if err := store.EnsureSchema(ctx); err != nil {
					t.Fatalf("EnsureSchema err = %v", err)
				}
			})

			// CompareAndSwap insert runs in 1 RTT.
			var e1 cas.Entry
			assertSingleRTT("CompareAndSwap(insert)", func() {
				var err error
				e1, err = store.CompareAndSwap(ctx, cas.CASRequest{
					Key:             "alpha",
					ExpectedVersion: 0,
					Value:           []byte("v1"),
				})
				if err != nil {
					t.Fatalf("CompareAndSwap insert err = %v", err)
				}
			})
			if e1.Version != 1 || !bytes.Equal(e1.Value, []byte("v1")) {
				t.Fatalf("e1 = %+v", e1)
			}

			// Get (hit) runs in 1 RTT.
			assertSingleRTT("Get(hit)", func() {
				got, err := store.Get(ctx, "alpha")
				if err != nil || got.Version != 1 || !bytes.Equal(got.Value, []byte("v1")) {
					t.Fatalf("Get(alpha) = (%+v, %v)", got, err)
				}
			})

			// Get (miss -> ErrNotFound) runs in 1 RTT.
			assertSingleRTT("Get(miss)", func() {
				if _, err := store.Get(ctx, "missing"); !errors.Is(err, cas.ErrNotFound) {
					t.Fatalf("Get(missing) err = %v, want ErrNotFound", err)
				}
			})

			// BatchGet runs in 1 RTT.
			assertSingleRTT("BatchGet", func() {
				res, err := store.BatchGet(ctx, []string{"alpha", "missing", "alpha"})
				if err != nil || len(res) != 1 || !bytes.Equal(res["alpha"].Value, []byte("v1")) {
					t.Fatalf("BatchGet = (%+v, %v)", res, err)
				}
			})

			// FenceLease runs in 1 RTT.
			var lease cas.Lease
			assertSingleRTT("FenceLease", func() {
				var err error
				lease, err = store.FenceLease(ctx, cas.FenceRequest{
					Key:   "alpha",
					Owner: "worker-1",
					TTL:   10 * time.Second,
				})
				if err != nil {
					t.Fatalf("FenceLease err = %v", err)
				}
			})

			// CompareAndSwap with lease runs in 1 RTT.
			assertSingleRTT("CompareAndSwap(leased)", func() {
				e2, err := store.CompareAndSwap(ctx, cas.CASRequest{
					Key:             "alpha",
					ExpectedVersion: 1,
					Value:           []byte("v2"),
					LeaseToken:      lease.Token,
					FenceEpoch:      lease.Epoch,
				})
				if err != nil || e2.Version != 2 || e2.Epoch != lease.Epoch {
					t.Fatalf("CompareAndSwap leased = (%+v, %v)", e2, err)
				}
			})

			// CompareAndSwap error paths (ErrFenced / ErrInvalidLease / ErrCASMismatch) also take 1 RTT.
			assertSingleRTT("CompareAndSwap(ErrFenced)", func() {
				if _, err := store.CompareAndSwap(ctx, cas.CASRequest{
					Key:             "alpha",
					ExpectedVersion: 2,
					Value:           []byte("stale"),
				}); !errors.Is(err, cas.ErrFenced) {
					t.Fatalf("expected ErrFenced, got %v", err)
				}
			})
			assertSingleRTT("CompareAndSwap(ErrInvalidLease)", func() {
				if _, err := store.CompareAndSwap(ctx, cas.CASRequest{
					Key:             "alpha",
					ExpectedVersion: 2,
					Value:           []byte("bad-tok"),
					LeaseToken:      "wrong",
					FenceEpoch:      lease.Epoch,
				}); !errors.Is(err, cas.ErrInvalidLease) {
					t.Fatalf("expected ErrInvalidLease, got %v", err)
				}
			})
			assertSingleRTT("CompareAndSwap(ErrCASMismatch)", func() {
				if _, err := store.CompareAndSwap(ctx, cas.CASRequest{
					Key:             "alpha",
					ExpectedVersion: 99,
					Value:           []byte("bad-ver"),
					LeaseToken:      lease.Token,
					FenceEpoch:      lease.Epoch,
				}); !errors.Is(err, cas.ErrCASMismatch) {
					t.Fatalf("expected ErrCASMismatch, got %v", err)
				}
			})

			// Client-side validation / empty BatchGet requires 0 RTTs.
			tc.Reset()
			srv.ResetBatches()
			if res, err := store.BatchGet(ctx, nil); err != nil || len(res) != 0 {
				t.Fatalf("BatchGet(nil) = (%v, %v)", res, err)
			}
			if _, err := store.Get(ctx, ""); !errors.Is(err, cas.ErrInvalidKey) {
				t.Fatalf("Get('') err = %v", err)
			}
			if _, err := store.FenceLease(ctx, cas.FenceRequest{Key: "k", Owner: "", TTL: time.Second}); !errors.Is(err, cas.ErrInvalidLease) {
				t.Fatalf("FenceLease empty owner err = %v", err)
			}
			rtts, writes, _ := tc.Stats()
			if rtts != 0 || writes != 0 || len(srv.Batches()) != 0 {
				t.Fatalf("expected 0 RTTs for local validation/empty BatchGet, got rtts=%d writes=%d batches=%d",
					rtts, writes, len(srv.Batches()))
			}

			// Verify nil vs non-nil empty slice preservation over the wire.
			eNil, err := store.CompareAndSwap(ctx, cas.CASRequest{Key: "nil-val", Value: nil})
			if err != nil || eNil.Value != nil {
				t.Fatalf("nil-val CAS = (%+v, %v), want Value == nil", eNil, err)
			}
			gNil, err := store.Get(ctx, "nil-val")
			if err != nil || gNil.Value != nil {
				t.Fatalf("nil-val Get = (%+v, %v), want Value == nil", gNil, err)
			}
			eEmpty, err := store.CompareAndSwap(ctx, cas.CASRequest{Key: "empty-val", Value: []byte{}})
			if err != nil || eEmpty.Value == nil || len(eEmpty.Value) != 0 {
				t.Fatalf("empty-val CAS = (%+v, %v), want non-nil empty slice", eEmpty, err)
			}
			gEmpty, err := store.Get(ctx, "empty-val")
			if err != nil || gEmpty.Value == nil || len(gEmpty.Value) != 0 {
				t.Fatalf("empty-val Get = (%+v, %v), want non-nil empty slice", gEmpty, err)
			}
		})
	}
}

func TestAuthAndTLSModes(t *testing.T) {
	certs := makeTestCertBundle(t, "auth.pgwire.test")

	cases := []struct {
		name     string
		srvCfg   fakeServerConfig
		sslMode  auth.SSLMode
		tlsCfg   *tls.Config
		password string
		wantErr  bool
	}{
		{
			name:    "trust_disable",
			srvCfg:  fakeServerConfig{AuthMode: authTrust, User: "u1"},
			sslMode: auth.SSLDisable,
		},
		{
			name:     "cleartext_prefer_fallback",
			srvCfg:   fakeServerConfig{AuthMode: authCleartext, User: "u1", Password: "pw1"},
			sslMode:  auth.SSLPrefer,
			password: "pw1",
		},
		{
			name:     "md5_tls_require",
			srvCfg:   fakeServerConfig{AuthMode: authMD5, User: "u1", Password: "pw1", TLSConfig: certs.serverTLS},
			sslMode:  auth.SSLRequire,
			password: "pw1",
		},
		{
			name:     "scram_verify_ca",
			srvCfg:   fakeServerConfig{AuthMode: authSCRAM, User: "u1", Password: "pw1", TLSConfig: certs.serverTLS},
			sslMode:  auth.SSLVerifyCA,
			tlsCfg:   &tls.Config{RootCAs: certs.rootPool},
			password: "pw1",
		},
		{
			name:     "scram_verify_full",
			srvCfg:   fakeServerConfig{AuthMode: authSCRAM, User: "u1", Password: "pw1", TLSConfig: certs.serverTLS},
			sslMode:  auth.SSLVerifyFull,
			tlsCfg:   &tls.Config{RootCAs: certs.rootPool, ServerName: "auth.pgwire.test"},
			password: "pw1",
		},
		{
			name:     "scram_wrong_password",
			srvCfg:   fakeServerConfig{AuthMode: authSCRAM, User: "u1", Password: "pw1"},
			sslMode:  auth.SSLDisable,
			password: "wrong",
			wantErr:  true,
		},
		{
			name:     "scram_tampered_server_signature",
			srvCfg:   fakeServerConfig{AuthMode: authSCRAM, User: "u1", Password: "pw1", TamperSCRAMFinal: true},
			sslMode:  auth.SSLDisable,
			password: "pw1",
			wantErr:  true,
		},
		{
			name:     "md5_wrong_password",
			srvCfg:   fakeServerConfig{AuthMode: authMD5, User: "u1", Password: "pw1"},
			sslMode:  auth.SSLDisable,
			password: "wrong",
			wantErr:  true,
		},
		{
			name:    "require_tls_rejected",
			srvCfg:  fakeServerConfig{AuthMode: authTrust, User: "u1"},
			sslMode: auth.SSLRequire,
			wantErr: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := startFakePGServer(t, tc.srvCfg)
			store, err := pg.Open(context.Background(), pg.Config{
				Addr:      srv.Addr(),
				User:      "u1",
				Password:  tc.password,
				SSLMode:   tc.sslMode,
				TLSConfig: tc.tlsCfg,
			})
			if tc.wantErr {
				if err == nil {
					_ = store.Close()
					t.Fatalf("expected Open error, got nil")
				}
				return
			}
			if err != nil {
				t.Fatalf("Open err = %v", err)
			}
			defer func() { _ = store.Close() }()

			if _, err := store.CompareAndSwap(context.Background(), cas.CASRequest{
				Key:   "k",
				Value: []byte("ok"),
			}); err != nil {
				t.Fatalf("CompareAndSwap after Open err = %v", err)
			}
		})
	}
}

func TestPGErrorResponseHandling(t *testing.T) {
	var failNext atomic.Bool
	srv := startFakePGServer(t, fakeServerConfig{
		AuthMode:            authSCRAM,
		User:                "erruser",
		Password:            "errpass",
		Database:            "errdb",
		RequireEnsureSchema: true,
		ErrorInjector: func(op, key, _ string) *wire.PGError {
			if failNext.Swap(false) {
				return &wire.PGError{
					Severity: "ERROR",
					Code:     "40001",
					Message:  fmt.Sprintf("could not serialize %s on %s", op, key),
				}
			}
			return nil
		},
	})

	// Bad database triggers startup ErrorResponse.
	if badStore, err := pg.Open(context.Background(), pg.Config{
		Addr:     srv.Addr(),
		User:     "erruser",
		Password: "errpass",
		Database: "missing_db",
		SSLMode:  auth.SSLDisable,
	}); err == nil {
		_ = badStore.Close()
		t.Fatalf("expected startup PGError for missing_db")
	} else {
		var pgErr *wire.PGError
		if !errors.As(err, &pgErr) || pgErr.Code != "3D000" {
			t.Fatalf("startup err = %v, want PGError 3D000", err)
		}
	}

	beforeConns := srv.totalConns.Load()
	store, err := pg.Open(context.Background(), pg.Config{
		Addr:     srv.Addr(),
		User:     "erruser",
		Password: "errpass",
		Database: "errdb",
		SSLMode:  auth.SSLDisable,
		MaxConns: 1, // Force connection reuse after ErrorResponse!
	})
	if err != nil {
		t.Fatalf("Open err = %v", err)
	}
	defer func() { _ = store.Close() }()

	ctx := context.Background()

	// Missing table before EnsureSchema yields SQLSTATE 42P01.
	_, err = store.Get(ctx, "k1")
	var pgErr *wire.PGError
	if !errors.As(err, &pgErr) || pgErr.Code != "42P01" {
		t.Fatalf("Get before EnsureSchema err = %v, want PGError 42P01", err)
	}

	// Same pooled connection stays synchronized and runs EnsureSchema cleanly.
	if err := store.EnsureSchema(ctx); err != nil {
		t.Fatalf("EnsureSchema err = %v", err)
	}
	// Idempotent EnsureSchema succeeds again.
	if err := store.EnsureSchema(ctx); err != nil {
		t.Fatalf("second EnsureSchema err = %v", err)
	}

	// Injected ErrorResponse on each operation is surfaced via *wire.PGError,
	// and subsequent operations continue reusing the same connection.
	ops := []struct {
		name string
		call func() error
	}{
		{name: "Get", call: func() error { _, err := store.Get(ctx, "k1"); return err }},
		{name: "BatchGet", call: func() error { _, err := store.BatchGet(ctx, []string{"k1"}); return err }},
		{name: "CompareAndSwap", call: func() error {
			_, err := store.CompareAndSwap(ctx, cas.CASRequest{Key: "k1", Value: []byte("v")})
			return err
		}},
		{name: "FenceLease", call: func() error {
			_, err := store.FenceLease(ctx, cas.FenceRequest{Key: "k1", Owner: "o", TTL: time.Second})
			return err
		}},
	}
	for _, op := range ops {
		failNext.Store(true)
		err := op.call()
		if !errors.As(err, &pgErr) || pgErr.Code != "40001" {
			t.Fatalf("%s injected err = %v, want PGError 40001", op.name, err)
		}
	}

	// Connection remains usable after all ErrorResponses.
	if _, err := store.CompareAndSwap(ctx, cas.CASRequest{Key: "k1", Value: []byte("recovered")}); err != nil {
		t.Fatalf("CompareAndSwap after ErrorResponses err = %v", err)
	}
	got, err := store.Get(ctx, "k1")
	if err != nil || !bytes.Equal(got.Value, []byte("recovered")) {
		t.Fatalf("Get after recovery = (%+v, %v)", got, err)
	}
	if gotConns := srv.totalConns.Load() - beforeConns; gotConns != 1 {
		t.Fatalf("expected 1 reused connection on MaxConns=1 after ErrorResponses, got %d", gotConns)
	}
}

func TestStorePoolingCancellationCloseAndEdgeCases(t *testing.T) {
	var slow atomic.Bool
	srv := startFakePGServer(t, fakeServerConfig{
		AuthMode:            authSCRAM,
		User:                "pool",
		Password:            "poolpw",
		RequireEnsureSchema: true,
		DelayQuery: func(op, key string) time.Duration {
			if slow.Load() && key == "slow" {
				return 150 * time.Millisecond
			}
			return 0
		},
	})

	store, err := pg.Open(context.Background(), pg.Config{
		Addr:     srv.Addr(),
		User:     "pool",
		Password: "poolpw",
		Table:    "custom_schema.cas_entries",
		SSLMode:  auth.SSLDisable,
		MaxConns: 2,
	})
	if err != nil {
		t.Fatalf("Open err = %v", err)
	}

	// Nil context tolerated cleanly.
	var nilCtx context.Context
	if err := store.EnsureSchema(nilCtx); err != nil {
		t.Fatalf("EnsureSchema(nilCtx) err = %v", err)
	}
	if _, err := store.CompareAndSwap(nilCtx, cas.CASRequest{Key: "seed", Value: []byte("v")}); err != nil {
		t.Fatalf("CompareAndSwap(nilCtx) err = %v", err)
	}

	// Mid-flight context deadline poisons/discards that connection and does not
	// leave the pool out of sync.
	slow.Store(true)
	shortCtx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	_, err = store.Get(shortCtx, "slow")
	cancel()
	slow.Store(false)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("slow Get err = %v, want DeadlineExceeded", err)
	}

	// Pool recovers immediately for subsequent operations.
	got, err := store.Get(context.Background(), "seed")
	if err != nil || !bytes.Equal(got.Value, []byte("v")) {
		t.Fatalf("Get(seed) after timeout recovery = (%+v, %v)", got, err)
	}

	// Epoch overflow guards (> math.MaxInt64).
	if _, err := store.FenceLease(context.Background(), cas.FenceRequest{
		Key:      "max",
		Owner:    "o1",
		MinEpoch: math.MaxInt64,
		TTL:      time.Second,
	}); err != nil {
		t.Fatalf("FenceLease(MaxInt64) err = %v", err)
	}
	if _, err := store.FenceLease(context.Background(), cas.FenceRequest{
		Key:   "max",
		Owner: "o2",
		TTL:   time.Second,
	}); !errors.Is(err, cas.ErrFenced) {
		t.Fatalf("FenceLease past MaxInt64 err = %v, want ErrFenced", err)
	}
	if _, err := store.CompareAndSwap(context.Background(), cas.CASRequest{
		Key:        "max",
		Value:      []byte("x"),
		FenceEpoch: uint64(math.MaxInt64) + 1,
	}); !errors.Is(err, cas.ErrFenced) {
		t.Fatalf("CompareAndSwap FenceEpoch > MaxInt64 err = %v, want ErrFenced", err)
	}

	// Concurrent stress with MaxConns=2 smaller than goroutine count (pool waiting).
	var wg sync.WaitGroup
	for g := range 12 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			ctx := context.Background()
			for r := range 10 {
				key := fmt.Sprintf("pool-%d-%d", id%3, r%2)
				_, _ = store.CompareAndSwap(ctx, cas.CASRequest{Key: key, Value: []byte("x")})
				_, _ = store.Get(ctx, key)
				_, _ = store.BatchGet(ctx, []string{key, "seed"})
				_, _ = store.FenceLease(ctx, cas.FenceRequest{Key: key + "-lease", Owner: "w", TTL: time.Second})
			}
		}(g)
	}
	wg.Wait()

	// Concurrent idempotent Close sends Terminate cleanly.
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range 25 {
				switch i % 4 {
				case 0:
					_, _ = store.Get(context.Background(), "seed")
				case 1:
					_, _ = store.BatchGet(context.Background(), []string{"seed"})
				case 2:
					_, _ = store.CompareAndSwap(context.Background(), cas.CASRequest{Key: "seed", ExpectedVersion: uint64(i), Value: []byte("z")})
				case 3:
					_, _ = store.FenceLease(context.Background(), cas.FenceRequest{Key: "seed2", Owner: "o", TTL: time.Second})
				}
			}
		}()
	}

	if err := store.Close(); err != nil {
		t.Fatalf("first Close err = %v", err)
	}
	if err := store.Close(); err != nil {
		t.Fatalf("second Close err = %v", err)
	}
	wg.Wait()

	if _, err := store.Get(context.Background(), "seed"); !errors.Is(err, cas.ErrClosed) {
		t.Fatalf("Get after Close err = %v, want ErrClosed", err)
	}
	if err := store.EnsureSchema(context.Background()); !errors.Is(err, cas.ErrClosed) {
		t.Fatalf("EnsureSchema after Close err = %v, want ErrClosed", err)
	}
	srv.waitTerminates(t, 1, 2*time.Second)
}

func TestConfigValidation(t *testing.T) {
	if _, err := pg.Open(context.Background(), pg.Config{}); err == nil {
		t.Fatalf("expected error for empty Addr and DialContext")
	}
	if _, err := pg.Open(context.Background(), pg.Config{Addr: "127.0.0.1:1", Table: "a.b.c"}); err == nil {
		t.Fatalf("expected error for invalid table name")
	}
	if _, err := pg.Open(context.Background(), pg.Config{Addr: "127.0.0.1:1", Table: "bad\x00tbl"}); err == nil {
		t.Fatalf("expected error for NUL in table name")
	}
	if _, err := pg.Open(context.Background(), pg.Config{Addr: "127.0.0.1:1", MaxFrameSize: -1}); err == nil {
		t.Fatalf("expected error for negative MaxFrameSize")
	}
	// Oversized, invalid UTF-8, and unknown SSLMode must return ErrInvalidSSLMode without panicking.
	for _, mode := range []auth.SSLMode{
		auth.SSLMode(strings.Repeat("x", 33)),
		auth.SSLMode("\xff\xfe"),
		auth.SSLMode("invalid-ssl-mode"),
	} {
		if _, err := pg.Open(context.Background(), pg.Config{Addr: "127.0.0.1:5432", SSLMode: mode}); !errors.Is(err, auth.ErrInvalidSSLMode) {
			t.Fatalf("Open(SSLMode=%q) err = %v, want auth.ErrInvalidSSLMode", mode, err)
		}
	}
	// Overlong table names (raw or after quote-doubling) must fail rather than truncating SQL.
	for _, tbl := range []string{
		strings.Repeat(`"`, 1500) + "." + strings.Repeat(`"`, 1500),
		strings.Repeat(`"`, 3000),
		strings.Repeat("a", 625),
	} {
		if _, err := pg.Open(context.Background(), pg.Config{Addr: "127.0.0.1:1", Table: tbl}); err == nil {
			t.Fatalf("Open(Table len=%d) err = nil, want error", len(tbl))
		}
	}
}

func TestNoDriverPackageImport(t *testing.T) {
	fset := token.NewFileSet()
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	for _, entry := range entries {
		if entry.IsDir() || filepath.Ext(entry.Name()) != ".go" {
			continue
		}
		f, err := parser.ParseFile(fset, entry.Name(), nil, parser.ImportsOnly)
		if err != nil {
			t.Fatalf("ParseFile(%s): %v", entry.Name(), err)
		}
		for _, imp := range f.Imports {
			path := strings.Trim(imp.Path.Value, `"`)
			if path == "github.com/WillBeebe/pgwire/driver" || strings.HasPrefix(path, "github.com/WillBeebe/pgwire/driver/") {
				t.Fatalf("%s unexpectedly imports forbidden driver package %q", entry.Name(), path)
			}
		}
	}
}

// postReadyCancelConn cancels ctx right as ReadyForQuery's payload byte is read
// during startup handshake and waits for context.AfterFunc to call SetDeadline,
// deterministically exercising the handshake cancellation/deadline leak race.
type postReadyCancelConn struct {
	net.Conn
	cancel       context.CancelFunc
	armed        atomic.Bool
	triggered    atomic.Bool
	deadlineDone chan struct{}
	once         sync.Once

	mu      sync.Mutex
	inFrame int
	hdr     [5]byte
	hdrPos  int
	curTag  byte
}

func newPostReadyCancelConn(raw net.Conn, cancel context.CancelFunc) *postReadyCancelConn {
	c := &postReadyCancelConn{
		Conn:         raw,
		cancel:       cancel,
		deadlineDone: make(chan struct{}),
	}
	c.armed.Store(true)
	return c
}

func (c *postReadyCancelConn) SetDeadline(t time.Time) error {
	err := c.Conn.SetDeadline(t)
	if c.triggered.Load() && !t.IsZero() {
		c.once.Do(func() { close(c.deadlineDone) })
	}
	return err
}

func (c *postReadyCancelConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 && c.armed.Load() {
		hitReady := false
		c.mu.Lock()
		for _, b := range p[:n] {
			if c.inFrame > 0 {
				c.inFrame--
				if c.inFrame == 0 && c.curTag == wire.TagReadyForQuery {
					hitReady = true
				}
				continue
			}
			c.hdr[c.hdrPos] = b
			c.hdrPos++
			if c.hdrPos == 5 {
				c.curTag = c.hdr[0]
				frameLen := int(uint32(c.hdr[1])<<24 | uint32(c.hdr[2])<<16 | uint32(c.hdr[3])<<8 | uint32(c.hdr[4]))
				c.inFrame = frameLen - 4
				c.hdrPos = 0
				if c.inFrame <= 0 && c.curTag == wire.TagReadyForQuery {
					hitReady = true
				}
			}
		}
		c.mu.Unlock()
		if hitReady && c.armed.Swap(false) {
			c.triggered.Store(true)
			c.cancel()
			<-c.deadlineDone
		}
	}
	return n, err
}

func TestHandshakeCancellationDoesNotLeakDeadline(t *testing.T) {
	srv := startFakePGServer(t, fakeServerConfig{
		AuthMode:            authSCRAM,
		User:                "hs",
		Password:            "hspw",
		RequireEnsureSchema: false,
	})

	// 1. Canceling ctx right as ReadyForQuery is read during Open must reject
	// the deadline-tainted connection rather than returning nil and pooling it.
	ctx, cancel := context.WithCancel(context.Background())
	store, err := pg.Open(ctx, pg.Config{
		Addr:     srv.Addr(),
		User:     "hs",
		Password: "hspw",
		SSLMode:  auth.SSLDisable,
		MaxConns: 2,
		DialContext: func(ctx context.Context, addr string) (net.Conn, error) {
			var d net.Dialer
			raw, err := d.DialContext(ctx, "tcp", addr)
			if err != nil {
				return nil, err
			}
			return newPostReadyCancelConn(raw, cancel), nil
		},
	})
	if !errors.Is(err, context.Canceled) {
		if store != nil {
			_ = store.Close()
		}
		t.Fatalf("Open with ReadyForQuery-race cancel err = %v, want context.Canceled", err)
	}

	// 2. Same race when expanding a live pool via acquire() on a 2nd connection
	// must also reject the tainted connection and leave the pool healthy.
	var dialCount atomic.Int32
	holdStarted := make(chan struct{})
	releaseHold := make(chan struct{})
	srvHeld := startFakePGServer(t, fakeServerConfig{
		AuthMode: authSCRAM,
		User:     "hs",
		Password: "hspw",
		DelayQuery: func(op, key string) time.Duration {
			if key == "hold" {
				close(holdStarted)
				<-releaseHold
			}
			return 0
		},
	})

	ctx2, cancel2 := context.WithCancel(context.Background())
	defer cancel2()
	poolStore, err := pg.Open(context.Background(), pg.Config{
		Addr:     srvHeld.Addr(),
		User:     "hs",
		Password: "hspw",
		SSLMode:  auth.SSLDisable,
		MaxConns: 2,
		DialContext: func(ctx context.Context, addr string) (net.Conn, error) {
			var d net.Dialer
			raw, err := d.DialContext(ctx, "tcp", addr)
			if err != nil {
				return nil, err
			}
			if dialCount.Add(1) == 2 {
				return newPostReadyCancelConn(raw, cancel2), nil
			}
			return raw, nil
		},
	})
	if err != nil {
		t.Fatalf("pool Open err = %v", err)
	}
	defer func() { _ = poolStore.Close() }()

	if _, err := poolStore.CompareAndSwap(context.Background(), cas.CASRequest{
		Key:   "seed",
		Value: []byte("ok"),
	}); err != nil {
		t.Fatalf("seed CAS err = %v", err)
	}

	var holdWG sync.WaitGroup
	holdWG.Add(1)
	go func() {
		defer holdWG.Done()
		_, _ = poolStore.Get(context.Background(), "hold")
	}()
	<-holdStarted

	_, err = poolStore.Get(ctx2, "seed")
	close(releaseHold)
	holdWG.Wait()
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("second-conn Get with ReadyForQuery-race cancel err = %v, want context.Canceled", err)
	}

	// Subsequent Background queries across multiple connections must not hit i/o timeout.
	for range 4 {
		got, err := poolStore.Get(context.Background(), "seed")
		if err != nil || !bytes.Equal(got.Value, []byte("ok")) {
			t.Fatalf("post-recovery Get(seed) = (%+v, %v)", got, err)
		}
	}
}

func TestFatalPGErrorNotMaskedByEOF(t *testing.T) {
	t.Run("fatal_closes_without_ready_for_query", func(t *testing.T) {
		var failFatal atomic.Bool
		srv := startFakePGServer(t, fakeServerConfig{
			AuthMode:            authSCRAM,
			User:                "fuser",
			Password:            "fpw",
			RequireEnsureSchema: true,
			ErrorInjector: func(op, key, _ string) *wire.PGError {
				if failFatal.Swap(false) {
					return &wire.PGError{
						Severity: "FATAL",
						Code:     "57P01",
						Message:  "terminating connection due to administrator command",
					}
				}
				return nil
			},
		})

		store, err := pg.Open(context.Background(), pg.Config{
			Addr:     srv.Addr(),
			User:     "fuser",
			Password: "fpw",
			SSLMode:  auth.SSLDisable,
			MaxConns: 1,
		})
		if err != nil {
			t.Fatalf("Open err = %v", err)
		}
		defer func() { _ = store.Close() }()

		ctx := context.Background()
		if err := store.EnsureSchema(ctx); err != nil {
			t.Fatalf("EnsureSchema err = %v", err)
		}
		if _, err := store.CompareAndSwap(ctx, cas.CASRequest{Key: "k", Value: []byte("v1")}); err != nil {
			t.Fatalf("CAS err = %v", err)
		}

		connsBefore := srv.totalConns.Load()
		failFatal.Store(true)
		_, err = store.Get(ctx, "k")
		var pgErr *wire.PGError
		if !errors.As(err, &pgErr) || pgErr.Code != "57P01" || pgErr.Severity != "FATAL" {
			t.Fatalf("Get on FATAL error = %v, want *wire.PGError 57P01 FATAL", err)
		}

		// Poisoned connection must be discarded so next query opens a fresh one and succeeds.
		got, err := store.Get(ctx, "k")
		if err != nil || !bytes.Equal(got.Value, []byte("v1")) {
			t.Fatalf("Get after FATAL recovery = (%+v, %v)", got, err)
		}
		if srv.totalConns.Load() <= connsBefore {
			t.Fatalf("expected new connection after FATAL eviction (before=%d, after=%d)", connsBefore, srv.totalConns.Load())
		}
	})

	t.Run("error_followed_by_abrupt_eof_without_ready_for_query", func(t *testing.T) {
		var failOnce atomic.Bool
		srv := startFakePGServer(t, fakeServerConfig{
			AuthMode:            authSCRAM,
			User:                "fuser",
			Password:            "fpw",
			RequireEnsureSchema: true,
			CloseOnError:        true,
			ErrorInjector: func(op, key, _ string) *wire.PGError {
				if failOnce.Swap(false) {
					return &wire.PGError{
						Severity:            "SCHWERWIEGEND",
						SeverityUnlocalized: "ERROR",
						Code:                "XX001",
						Message:             "connection dropped right after error",
					}
				}
				return nil
			},
		})

		store, err := pg.Open(context.Background(), pg.Config{
			Addr:     srv.Addr(),
			User:     "fuser",
			Password: "fpw",
			SSLMode:  auth.SSLDisable,
			MaxConns: 1,
		})
		if err != nil {
			t.Fatalf("Open err = %v", err)
		}
		defer func() { _ = store.Close() }()

		ctx := context.Background()
		if err := store.EnsureSchema(ctx); err != nil {
			t.Fatalf("EnsureSchema err = %v", err)
		}

		failOnce.Store(true)
		_, err = store.CompareAndSwap(ctx, cas.CASRequest{Key: "k", Value: []byte("v")})
		var pgErr *wire.PGError
		if !errors.As(err, &pgErr) || pgErr.Code != "XX001" {
			t.Fatalf("CAS err on ErrorResponse+EOF = %v, want *wire.PGError XX001", err)
		}

		// Subsequent call dials a fresh connection cleanly.
		if _, err := store.CompareAndSwap(ctx, cas.CASRequest{Key: "k", Value: []byte("v")}); err != nil {
			t.Fatalf("CAS recovery err = %v", err)
		}
	})
}

type deadlineRaceConn struct {
	net.Conn
	failNextRead  *atomic.Bool
	failNextWrite *atomic.Bool
}

func (c *deadlineRaceConn) Read(p []byte) (int, error) {
	if c.failNextRead != nil && c.failNextRead.Swap(false) {
		return 0, &net.OpError{Op: "read", Net: "tcp", Err: os.ErrDeadlineExceeded}
	}
	return c.Conn.Read(p)
}

func (c *deadlineRaceConn) Write(p []byte) (int, error) {
	if c.failNextWrite != nil && c.failNextWrite.Swap(false) {
		return 0, &net.OpError{Op: "write", Net: "tcp", Err: os.ErrDeadlineExceeded}
	}
	return c.Conn.Write(p)
}

func TestDeadlineTimerRaceMapsToContextDeadlineExceeded(t *testing.T) {
	srv := startFakePGServer(t, fakeServerConfig{
		AuthMode: authSCRAM,
		User:     "dluser",
		Password: "dlpw",
	})

	// 1. Handshake timer race (Open with future deadline while Read returns os.ErrDeadlineExceeded).
	var failHandshakeRead atomic.Bool
	failHandshakeRead.Store(true)
	hsCtx, hsCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer hsCancel()
	if badStore, err := pg.Open(hsCtx, pg.Config{
		Addr:     srv.Addr(),
		User:     "dluser",
		Password: "dlpw",
		SSLMode:  auth.SSLDisable,
		DialContext: func(ctx context.Context, addr string) (net.Conn, error) {
			var d net.Dialer
			raw, err := d.DialContext(ctx, "tcp", addr)
			if err != nil {
				return nil, err
			}
			return &deadlineRaceConn{Conn: raw, failNextRead: &failHandshakeRead}, nil
		},
	}); !errors.Is(err, context.DeadlineExceeded) {
		if badStore != nil {
			_ = badStore.Close()
		}
		t.Fatalf("Open on handshake deadline timer race err = %v, want context.DeadlineExceeded", err)
	}

	// 2. execSingleRTT read & write timer race while ctx.Err() == nil.
	var failQueryRead atomic.Bool
	var failQueryWrite atomic.Bool
	store, err := pg.Open(context.Background(), pg.Config{
		Addr:     srv.Addr(),
		User:     "dluser",
		Password: "dlpw",
		SSLMode:  auth.SSLDisable,
		MaxConns: 1,
		DialContext: func(ctx context.Context, addr string) (net.Conn, error) {
			var d net.Dialer
			raw, err := d.DialContext(ctx, "tcp", addr)
			if err != nil {
				return nil, err
			}
			return &deadlineRaceConn{
				Conn:          raw,
				failNextRead:  &failQueryRead,
				failNextWrite: &failQueryWrite,
			}, nil
		},
	})
	if err != nil {
		t.Fatalf("Open err = %v", err)
	}
	defer func() { _ = store.Close() }()

	if _, err := store.CompareAndSwap(context.Background(), cas.CASRequest{Key: "k", Value: []byte("v")}); err != nil {
		t.Fatalf("seed CAS err = %v", err)
	}

	// Read timer race: ctx has a 5s deadline (ctx.Err() == nil), net.Conn returns os.ErrDeadlineExceeded.
	readCtx, readCancel := context.WithTimeout(context.Background(), 5*time.Second)
	failQueryRead.Store(true)
	_, err = store.Get(readCtx, "k")
	readCancel()
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Get on read deadline timer race err = %v, want context.DeadlineExceeded", err)
	}

	// Pool evicted the poisoned connection and recovers cleanly.
	got, err := store.Get(context.Background(), "k")
	if err != nil || !bytes.Equal(got.Value, []byte("v")) {
		t.Fatalf("Get recovery after read timer race = (%+v, %v)", got, err)
	}

	// Write timer race: ctx has a 5s deadline (ctx.Err() == nil), net.Conn returns os.ErrDeadlineExceeded on Write.
	writeCtx, writeCancel := context.WithTimeout(context.Background(), 5*time.Second)
	failQueryWrite.Store(true)
	_, err = store.CompareAndSwap(writeCtx, cas.CASRequest{
		Key:             "k",
		ExpectedVersion: 1,
		Value:           []byte("v2"),
	})
	writeCancel()
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("CAS on write deadline timer race err = %v, want context.DeadlineExceeded", err)
	}

	// Without a context deadline, os.ErrDeadlineExceeded must NOT be rewritten to context.DeadlineExceeded.
	failQueryRead.Store(true)
	_, err = store.Get(context.Background(), "k")
	if !errors.Is(err, os.ErrDeadlineExceeded) || errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Get without ctx deadline err = %v, want os.ErrDeadlineExceeded (not context.DeadlineExceeded)", err)
	}

	got, err = store.Get(context.Background(), "k")
	if err != nil || !bytes.Equal(got.Value, []byte("v")) {
		t.Fatalf("final Get recovery = (%+v, %v)", got, err)
	}
}
