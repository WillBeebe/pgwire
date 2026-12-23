package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"math"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/WillBeebe/pgwire/auth"
	"github.com/WillBeebe/pgwire/cas"
	"github.com/WillBeebe/pgwire/oids"
	"github.com/WillBeebe/pgwire/wire"
)

type fakePGConfig struct {
	user                string
	password            string
	database            string
	requireEnsureSchema bool
	tlsConfig           *tls.Config
}

type fakePGCASRow struct {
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

type fakePGCASServer struct {
	cfg      fakePGConfig
	listener net.Listener

	mu         sync.Mutex
	closed     bool
	conns      map[net.Conn]struct{}
	tables     map[string]map[string]*fakePGCASRow
	nextConnID atomic.Int64
	terminates atomic.Int64
	wg         sync.WaitGroup
}

func startFakePGCASServer(t *testing.T, cfg fakePGConfig) *fakePGCASServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen fake pg: %v", err)
	}
	srv := &fakePGCASServer{
		cfg:      cfg,
		listener: ln,
		conns:    make(map[net.Conn]struct{}),
		tables:   make(map[string]map[string]*fakePGCASRow),
	}
	if !cfg.requireEnsureSchema {
		srv.tables["cas_entries"] = make(map[string]*fakePGCASRow)
	}
	srv.wg.Add(1)
	go srv.acceptLoop()
	t.Cleanup(func() {
		_ = srv.Close()
	})
	return srv
}

func (s *fakePGCASServer) Addr() string {
	return s.listener.Addr().String()
}

func (s *fakePGCASServer) HasTable(name string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.tables[normalizePGTableName(name)]
	return ok
}

func (s *fakePGCASServer) Close() error {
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

func (s *fakePGCASServer) waitTerminates(t *testing.T, want int64, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for s.terminates.Load() < want {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for >= %d PG Terminate frames (got %d)", want, s.terminates.Load())
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func (s *fakePGCASServer) acceptLoop() {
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

func (s *fakePGCASServer) serveConn(conn net.Conn, activeConn *net.Conn, connID int64) {
	rd := wire.NewReader(conn)
	wr := wire.NewWriter(conn)

	msg, err := rd.ReadStartup()
	if err != nil {
		return
	}
	if _, isSSL := msg.(*wire.SSLRequest); isSSL {
		if s.cfg.tlsConfig == nil {
			if err := wire.WriteSSLResponse(conn, false); err != nil {
				return
			}
		} else {
			if err := wire.WriteSSLResponse(conn, true); err != nil {
				return
			}
			tlsConn := tls.Server(conn, s.cfg.tlsConfig)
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
	if s.cfg.user != "" && user != s.cfg.user {
		_ = wr.WriteBackend(&wire.PGError{
			Severity: "FATAL",
			Code:     "28P01",
			Message:  fmt.Sprintf("password authentication failed for user %q", user),
		})
		return
	}
	if s.cfg.database != "" && db != s.cfg.database {
		_ = wr.WriteBackend(&wire.PGError{
			Severity: "FATAL",
			Code:     "3D000",
			Message:  fmt.Sprintf("database %q does not exist", db),
		})
		return
	}
	if s.cfg.password != "" && !s.authenticateSCRAM(rd, wr) {
		return
	}

	if err := wr.WriteBackend(
		&wire.AuthenticationOk{},
		&wire.ParameterStatus{Name: "server_version", Value: "16.0-fake"},
		&wire.ParameterStatus{Name: "client_encoding", Value: "UTF8"},
		&wire.BackendKeyData{PID: int32(1000 + connID), SecretKey: int32(0x1000 + connID)},
		&wire.ReadyForQuery{TxStatus: wire.TxIdle},
	); err != nil {
		return
	}

	stmts := make(map[string]*wire.Parse)
	portals := make(map[string]*wire.Bind)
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
			if !inError {
				stmts[m.Name] = m
				pendingOut = append(pendingOut, &wire.ParseComplete{})
			}
		case *wire.Bind:
			if !inError {
				if _, exists := stmts[m.PreparedStatement]; !exists {
					inError = true
					pendingOut = append(pendingOut, &wire.PGError{Severity: "ERROR", Code: "26000", Message: "missing statement"})
					continue
				}
				portals[m.DestinationPortal] = m
				pendingOut = append(pendingOut, &wire.BindComplete{})
			}
		case *wire.Describe:
			if !inError {
				pendingOut = append(pendingOut, &wire.NoData{})
			}
		case *wire.Execute:
			if !inError {
				portal := portals[m.Portal]
				if portal == nil {
					inError = true
					pendingOut = append(pendingOut, &wire.PGError{Severity: "ERROR", Code: "34000", Message: "missing portal"})
					continue
				}
				outMsgs, pgErr := s.executeSQL(stmts[portal.PreparedStatement], portal)
				if pgErr != nil {
					inError = true
					pendingOut = append(pendingOut, pgErr)
				} else {
					pendingOut = append(pendingOut, outMsgs...)
				}
			}
		case *wire.Sync:
			pendingOut = append(pendingOut, &wire.ReadyForQuery{TxStatus: wire.TxIdle})
			if err := wr.WriteBackend(pendingOut...); err != nil {
				return
			}
			pendingOut = nil
			inError = false
		}
	}
}

func (s *fakePGCASServer) authenticateSCRAM(rd *wire.Reader, wr *wire.Writer) bool {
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
	clientFirstBare := strings.TrimPrefix(string(saslInit.Data), "n,,")
	clientNonce := parseFakeSCRAMAttrs(clientFirstBare)['r']
	if clientNonce == "" {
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
		return false
	}
	clientFinalWithoutProof := clientFinal[:idx]
	clientProof, err := base64.StdEncoding.DecodeString(clientFinal[idx+3:])
	if err != nil {
		return false
	}
	finalAttrs := parseFakeSCRAMAttrs(clientFinalWithoutProof)
	if finalAttrs['c'] != "biws" || finalAttrs['r'] != combinedNonce {
		_ = wr.WriteBackend(&wire.PGError{Severity: "FATAL", Code: "28P01", Message: "SCRAM binding mismatch"})
		return false
	}

	preppedPass, err := auth.SASLPrep(s.cfg.password)
	if err != nil {
		return false
	}
	saltedPass, err := auth.PBKDF2SHA256([]byte(preppedPass), salt[:], iterations, sha256.Size)
	if err != nil {
		return false
	}
	clientKey := fakeHMACSHA256(saltedPass, []byte("Client Key"))
	storedKey := sha256.Sum256(clientKey)
	authMsg := clientFirstBare + "," + serverFirst + "," + clientFinalWithoutProof
	clientSig := fakeHMACSHA256(storedKey[:], []byte(authMsg))
	if len(clientProof) != len(clientSig) {
		return false
	}
	recoveredKey := make([]byte, len(clientKey))
	for i := range clientKey {
		recoveredKey[i] = clientProof[i] ^ clientSig[i]
	}
	recoveredStored := sha256.Sum256(recoveredKey)
	if subtle.ConstantTimeCompare(recoveredStored[:], storedKey[:]) != 1 {
		_ = wr.WriteBackend(&wire.PGError{Severity: "FATAL", Code: "28P01", Message: "SCRAM auth failed"})
		return false
	}

	serverKey := fakeHMACSHA256(saltedPass, []byte("Server Key"))
	serverSig := fakeHMACSHA256(serverKey, []byte(authMsg))
	return wr.WriteBackend(&wire.AuthenticationSASLFinal{
		Data: []byte("v=" + base64.StdEncoding.EncodeToString(serverSig)),
	}) == nil
}

func (s *fakePGCASServer) executeSQL(stmt *wire.Parse, bind *wire.Bind) ([]wire.BackendMessage, *wire.PGError) {
	q := strings.TrimSpace(stmt.Query)

	if strings.HasPrefix(q, "CREATE TABLE IF NOT EXISTS ") {
		rest := strings.TrimPrefix(q, "CREATE TABLE IF NOT EXISTS ")
		idx := strings.IndexByte(rest, '(')
		if idx < 0 {
			return nil, &wire.PGError{Severity: "ERROR", Code: "42601", Message: "malformed CREATE TABLE"}
		}
		tbl := normalizePGTableName(rest[:idx])
		s.mu.Lock()
		if _, ok := s.tables[tbl]; !ok {
			s.tables[tbl] = make(map[string]*fakePGCASRow)
		}
		s.mu.Unlock()
		return []wire.BackendMessage{&wire.CommandComplete{CommandTag: "CREATE TABLE"}}, nil
	}

	if strings.HasPrefix(q, "SELECT key, value, version, epoch, updated_at FROM ") {
		rest := strings.TrimPrefix(q, "SELECT key, value, version, epoch, updated_at FROM ")
		whereIdx := strings.Index(rest, " WHERE ")
		if whereIdx < 0 {
			return nil, &wire.PGError{Severity: "ERROR", Code: "42601", Message: "missing WHERE"}
		}
		tbl := normalizePGTableName(rest[:whereIdx])
		whereClause := rest[whereIdx+len(" WHERE "):]

		if strings.HasPrefix(whereClause, "key = $1") {
			key, err := oids.DecodeText(bind.Parameters[0], oids.FormatBinary)
			if err != nil {
				return nil, &wire.PGError{Severity: "ERROR", Code: "22023", Message: err.Error()}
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
				dr, err := encodeFakeEntryRow(key, row)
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
			for i, p := range bind.Parameters {
				k, err := oids.DecodeText(p, oids.FormatBinary)
				if err != nil {
					return nil, &wire.PGError{Severity: "ERROR", Code: "22023", Message: err.Error()}
				}
				keys[i] = k
			}
			s.mu.Lock()
			tblMap, exists := s.tables[tbl]
			if !exists {
				s.mu.Unlock()
				return nil, &wire.PGError{Severity: "ERROR", Code: "42P01", Message: fmt.Sprintf("relation %q does not exist", tbl)}
			}
			var msgs []wire.BackendMessage
			count := 0
			for _, k := range keys {
				if row := tblMap[k]; row != nil && row.present {
					dr, err := encodeFakeEntryRow(k, row)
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

	if strings.HasPrefix(q, "WITH") && strings.Contains(q, "FOR UPDATE") && strings.Contains(q, "chk.status") {
		tbl, ok := extractFakeTableBetween(q, "FROM ", "\n    WHERE key = $1")
		if !ok || len(bind.Parameters) != 5 {
			return nil, &wire.PGError{Severity: "ERROR", Code: "42601", Message: "malformed CAS SQL"}
		}
		key, err := oids.DecodeText(bind.Parameters[0], oids.FormatBinary)
		if err != nil {
			return nil, &wire.PGError{Severity: "ERROR", Code: "22023", Message: err.Error()}
		}
		var val []byte
		if bind.Parameters[1] != nil {
			val, err = oids.DecodeBytea(bind.Parameters[1], oids.FormatBinary)
			if err != nil {
				return nil, &wire.PGError{Severity: "ERROR", Code: "22023", Message: err.Error()}
			}
		}
		expectedVer, err := oids.DecodeInt8(bind.Parameters[2], oids.FormatBinary)
		if err != nil {
			return nil, &wire.PGError{Severity: "ERROR", Code: "22023", Message: err.Error()}
		}
		leaseToken, err := oids.DecodeText(bind.Parameters[3], oids.FormatBinary)
		if err != nil {
			return nil, &wire.PGError{Severity: "ERROR", Code: "22023", Message: err.Error()}
		}
		fenceEpoch, err := oids.DecodeInt8(bind.Parameters[4], oids.FormatBinary)
		if err != nil {
			return nil, &wire.PGError{Severity: "ERROR", Code: "22023", Message: err.Error()}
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
					nextEpoch := row.epoch
					if !row.hasLease && fenceEpoch > 0 {
						nextEpoch = uint64(fenceEpoch)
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
				row = &fakePGCASRow{
					present:   true,
					value:     cas.CloneBytes(val),
					version:   1,
					epoch:     uint64(fenceEpoch),
					updatedAt: now,
				}
				tblMap[key] = row
			}
		}
		dr, err := encodeFakeCASStatusRow(status, key, row)
		s.mu.Unlock()
		if err != nil {
			return nil, &wire.PGError{Severity: "ERROR", Code: "XX000", Message: err.Error()}
		}
		return []wire.BackendMessage{dr, &wire.CommandComplete{CommandTag: "SELECT 1"}}, nil
	}

	if strings.HasPrefix(q, "INSERT INTO ") && strings.Contains(q, "ON CONFLICT (key) DO UPDATE") {
		tbl, ok := extractFakeTableBetween(q, "INSERT INTO ", " (key,")
		if !ok || len(bind.Parameters) != 5 {
			return nil, &wire.PGError{Severity: "ERROR", Code: "42601", Message: "malformed FenceLease SQL"}
		}
		key, err := oids.DecodeText(bind.Parameters[0], oids.FormatBinary)
		if err != nil {
			return nil, &wire.PGError{Severity: "ERROR", Code: "22023", Message: err.Error()}
		}
		owner, err := oids.DecodeText(bind.Parameters[1], oids.FormatBinary)
		if err != nil {
			return nil, &wire.PGError{Severity: "ERROR", Code: "22023", Message: err.Error()}
		}
		token, err := oids.DecodeText(bind.Parameters[2], oids.FormatBinary)
		if err != nil {
			return nil, &wire.PGError{Severity: "ERROR", Code: "22023", Message: err.Error()}
		}
		minEpoch, err := oids.DecodeInt8(bind.Parameters[3], oids.FormatBinary)
		if err != nil {
			return nil, &wire.PGError{Severity: "ERROR", Code: "22023", Message: err.Error()}
		}
		ttlMicros, err := oids.DecodeInt8(bind.Parameters[4], oids.FormatBinary)
		if err != nil {
			return nil, &wire.PGError{Severity: "ERROR", Code: "22023", Message: err.Error()}
		}

		s.mu.Lock()
		tblMap, exists := s.tables[tbl]
		if !exists {
			s.mu.Unlock()
			return nil, &wire.PGError{Severity: "ERROR", Code: "42P01", Message: fmt.Sprintf("relation %q does not exist", tbl)}
		}
		now := time.Now().UTC()
		row := tblMap[key]
		nextEpoch := uint64(1)
		if row != nil {
			nextEpoch = row.epoch + 1
		}
		if minEpoch > 0 && uint64(minEpoch) > nextEpoch {
			nextEpoch = uint64(minEpoch)
		}
		if row == nil {
			row = &fakePGCASRow{updatedAt: now}
			tblMap[key] = row
		}
		row.epoch = nextEpoch
		row.leaseOwner = owner
		row.leaseToken = token
		row.leaseExp = now.Add(time.Duration(ttlMicros) * time.Microsecond)
		row.hasLease = true
		dr, err := encodeFakeLeaseRow(key, row)
		s.mu.Unlock()
		if err != nil {
			return nil, &wire.PGError{Severity: "ERROR", Code: "XX000", Message: err.Error()}
		}
		return []wire.BackendMessage{dr, &wire.CommandComplete{CommandTag: "INSERT 0 1"}}, nil
	}

	return nil, &wire.PGError{Severity: "ERROR", Code: "42601", Message: "unsupported query"}
}

func encodeFakeEntryRow(key string, row *fakePGCASRow) (*wire.DataRow, error) {
	kEnc, err := oids.EncodeText(key, oids.FormatBinary)
	if err != nil {
		return nil, err
	}
	vEnc, err := oids.EncodeBytea(row.value, oids.FormatBinary)
	if err != nil {
		return nil, err
	}
	verEnc, err := oids.EncodeInt8(int64(row.version), oids.FormatBinary)
	if err != nil {
		return nil, err
	}
	epEnc, err := oids.EncodeInt8(int64(row.epoch), oids.FormatBinary)
	if err != nil {
		return nil, err
	}
	tsEnc, err := oids.EncodeTimestamptz(row.updatedAt, oids.FormatBinary)
	if err != nil {
		return nil, err
	}
	return &wire.DataRow{Values: [][]byte{kEnc, vEnc, verEnc, epEnc, tsEnc}}, nil
}

func encodeFakeCASStatusRow(status, key string, row *fakePGCASRow) (*wire.DataRow, error) {
	stEnc, err := oids.EncodeText(status, oids.FormatBinary)
	if err != nil {
		return nil, err
	}
	if status != "ok" {
		return &wire.DataRow{Values: [][]byte{stEnc, nil, nil, nil, nil, nil}}, nil
	}
	entryDR, err := encodeFakeEntryRow(key, row)
	if err != nil {
		return nil, err
	}
	return &wire.DataRow{Values: append([][]byte{stEnc}, entryDR.Values...)}, nil
}

func encodeFakeLeaseRow(key string, row *fakePGCASRow) (*wire.DataRow, error) {
	kEnc, err := oids.EncodeText(key, oids.FormatBinary)
	if err != nil {
		return nil, err
	}
	oEnc, err := oids.EncodeText(row.leaseOwner, oids.FormatBinary)
	if err != nil {
		return nil, err
	}
	epEnc, err := oids.EncodeInt8(int64(row.epoch), oids.FormatBinary)
	if err != nil {
		return nil, err
	}
	tokEnc, err := oids.EncodeText(row.leaseToken, oids.FormatBinary)
	if err != nil {
		return nil, err
	}
	expEnc, err := oids.EncodeTimestamptz(row.leaseExp, oids.FormatBinary)
	if err != nil {
		return nil, err
	}
	return &wire.DataRow{Values: [][]byte{kEnc, oEnc, epEnc, tokEnc, expEnc}}, nil
}

func normalizePGTableName(raw string) string {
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

func extractFakeTableBetween(s, prefix, suffix string) (string, bool) {
	start := strings.Index(s, prefix)
	if start < 0 {
		return "", false
	}
	rest := s[start+len(prefix):]
	end := strings.Index(rest, suffix)
	if end < 0 {
		return "", false
	}
	return normalizePGTableName(rest[:end]), true
}

func parseFakeSCRAMAttrs(s string) map[byte]string {
	out := make(map[byte]string)
	for _, part := range strings.Split(s, ",") {
		k, v, ok := strings.Cut(part, "=")
		if ok && len(k) == 1 {
			out[k[0]] = v
		}
	}
	return out
}

func fakeHMACSHA256(key, data []byte) []byte {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write(data)
	return mac.Sum(nil)
}
