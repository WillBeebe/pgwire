package auth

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
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"math/big"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestPBKDF2SHA256(t *testing.T) {
	t.Parallel()

	// Vectors verified against RFC 7914 Section 11 PBKDF2-HMAC-SHA256.
	vectors := []struct {
		name     string
		password string
		salt     string
		iter     int
		keyLen   int
		wantHex  string
	}{
		{
			name:     "rfc7914_iter1",
			password: "passwd",
			salt:     "salt",
			iter:     1,
			keyLen:   64,
			wantHex:  "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783",
		},
		{
			name:     "rfc7914_iter80000",
			password: "Password",
			salt:     "NaCl",
			iter:     80000,
			keyLen:   64,
			wantHex:  "4ddcd8f60b98be21830cee5ef22701f9641a4418d04c0414aeff08876b34ab56a1d425a1225833549adb841b51c9b3176a272bdebba1d078478f62b397f33c8d",
		},
	}

	for _, tc := range vectors {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := PBKDF2SHA256([]byte(tc.password), []byte(tc.salt), tc.iter, tc.keyLen)
			if err != nil {
				t.Fatalf("PBKDF2SHA256 error: %v", err)
			}
			if gotHex := hex.EncodeToString(got); gotHex != tc.wantHex {
				t.Fatalf("PBKDF2SHA256 = %s, want %s", gotHex, tc.wantHex)
			}
		})
	}

	invalidCases := []struct {
		name   string
		iter   int
		keyLen int
	}{
		{name: "zero_iter", iter: 0, keyLen: 32},
		{name: "negative_iter", iter: -5, keyLen: 32},
		{name: "zero_keylen", iter: 1, keyLen: 0},
		{name: "negative_keylen", iter: 1, keyLen: -1},
	}
	for _, tc := range invalidCases {
		t.Run("invalid/"+tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := PBKDF2SHA256([]byte("pw"), []byte("salt"), tc.iter, tc.keyLen)
			if !errors.Is(err, ErrInvalidPBKDF2Params) {
				t.Fatalf("PBKDF2SHA256 err = %v, want %v", err, ErrInvalidPBKDF2Params)
			}
		})
	}
}

func TestSASLPrepAndEscape(t *testing.T) {
	t.Parallel()

	t.Run("valid_mappings", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			in   string
			want string
		}{
			{in: "", want: ""},
			{in: "user", want: "user"},
			{in: "USER", want: "USER"},
			{in: "a b=c,d", want: "a b=c,d"},
			{in: "I\u00ADX", want: "IX"},           // RFC 4013 Section 3 (B.1 soft hyphen)
			{in: "p\u200B\uFEFFwd", want: "pwd"},   // B.1 zero-width space & BOM
			{in: "foo\u00A0bar", want: "foo bar"},  // C.1.2 NBSP -> ASCII space
			{in: "a\u2003b\u3000c", want: "a b c"}, // C.1.2 em space & ideographic space
			{in: "caf\u00E9", want: "caf\u00E9"},   // Precomposed UTF-8 preserved
		}
		for _, tc := range cases {
			got, err := SASLPrep(tc.in)
			if err != nil {
				t.Fatalf("SASLPrep(%q) unexpected error: %v", tc.in, err)
			}
			if got != tc.want {
				t.Fatalf("SASLPrep(%q) = %q, want %q", tc.in, got, tc.want)
			}
		}
	})

	t.Run("username_escaping", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			in   string
			want string
		}{
			{in: "alice", want: "alice"},
			{in: "a=b,c", want: "a=3Db=2Cc"},
			{in: "=2C", want: "=3D2C"},
			{in: "u\u00ADser,1=2", want: "user=2C1=3D2"},
		}
		for _, tc := range cases {
			got, err := EscapeSASLName(tc.in)
			if err != nil {
				t.Fatalf("EscapeSASLName(%q) error: %v", tc.in, err)
			}
			if got != tc.want {
				t.Fatalf("EscapeSASLName(%q) = %q, want %q", tc.in, got, tc.want)
			}
		}
	})

	t.Run("prohibited_and_invalid_utf8", func(t *testing.T) {
		t.Parallel()
		if _, err := SASLPrep("\xff\xfe"); !errors.Is(err, ErrInvalidUTF8) {
			t.Fatalf("invalid UTF-8 err = %v, want %v", err, ErrInvalidUTF8)
		}

		prohibited := []string{
			"\x00",       // NUL (C.2.1)
			"a\x07b",     // BEL (C.2.1, RFC 4013 Section 3)
			"\x7f",       // DEL (C.2.1)
			"\u0085",     // NEL (C.2.2)
			"\uE000",     // Private Use (C.3)
			"\uFDD0",     // Non-character (C.4)
			"\uFFFD",     // Replacement char (C.6)
			"\u2FF0",     // Ideographic description (C.7)
			"\u202E",     // Bidi override (C.8)
			"\U000E0020", // Tagging char (C.9)
		}
		for _, s := range prohibited {
			if _, err := SASLPrep(s); !errors.Is(err, ErrProhibitedCharacter) {
				t.Fatalf("SASLPrep(%q) err = %v, want %v", s, err, ErrProhibitedCharacter)
			}
		}
	})
}

func TestSCRAM_RFC7677Vector(t *testing.T) {
	t.Parallel()

	// Exact test vector from RFC 7677 Section 3.
	client, err := NewSCRAMClient("user", "pencil", WithNonce("rOprNGfwEbeRWgbNEkqO"))
	if err != nil {
		t.Fatalf("NewSCRAMClient error: %v", err)
	}

	clientFirst, err := client.ClientFirst()
	if err != nil {
		t.Fatalf("ClientFirst error: %v", err)
	}
	const wantClientFirst = "n,,n=user,r=rOprNGfwEbeRWgbNEkqO"
	if clientFirst != wantClientFirst {
		t.Fatalf("ClientFirst = %q, want %q", clientFirst, wantClientFirst)
	}

	const serverFirst = "r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096"
	clientFinal, err := client.Step(serverFirst)
	if err != nil {
		t.Fatalf("Step error: %v", err)
	}
	const wantClientFinal = "c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ="
	if clientFinal != wantClientFinal {
		t.Fatalf("Step = %q, want %q", clientFinal, wantClientFinal)
	}

	const serverFinal = "v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4="
	if err := client.VerifyServerFinal(serverFinal); err != nil {
		t.Fatalf("VerifyServerFinal error: %v", err)
	}
}

type mockSCRAMServer struct {
	username   string
	storedKey  []byte
	serverKey  []byte
	saltB64    string
	iterations int
	appendExt  bool
}

func newMockSCRAMServer(t *testing.T, username, password string, iter int) *mockSCRAMServer {
	t.Helper()
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		t.Fatalf("rand.Read salt: %v", err)
	}
	preppedPass, err := SASLPrep(password)
	if err != nil {
		t.Fatalf("SASLPrep password: %v", err)
	}
	salted, err := PBKDF2SHA256([]byte(preppedPass), salt, iter, sha256.Size)
	if err != nil {
		t.Fatalf("PBKDF2SHA256: %v", err)
	}
	ck := hmacSHA256(salted, []byte("Client Key"))
	skSum := sha256.Sum256(ck)
	serverKey := hmacSHA256(salted, []byte("Server Key"))
	return &mockSCRAMServer{
		username:   username,
		storedKey:  skSum[:],
		serverKey:  serverKey,
		saltB64:    base64.StdEncoding.EncodeToString(salt),
		iterations: iter,
	}
}

func (s *mockSCRAMServer) handshake(t *testing.T, clientFirst string, respond func(serverFirst string) (string, error)) (string, error) {
	t.Helper()
	if !strings.HasPrefix(clientFirst, "n,,") {
		t.Fatalf("expected n,, GS2 header, got %q", clientFirst)
	}
	clientFirstBare := strings.TrimPrefix(clientFirst, "n,,")
	attrs, err := parseSCRAMAttributes(clientFirstBare)
	if err != nil {
		t.Fatalf("mock server parse clientFirst: %v", err)
	}
	wantEscapedUser, err := EscapeSASLName(s.username)
	if err != nil {
		t.Fatalf("EscapeSASLName: %v", err)
	}
	if attrs['n'] != wantEscapedUser {
		t.Fatalf("mock server username = %q, want %q", attrs['n'], wantEscapedUser)
	}

	srvNonceBytes := make([]byte, 12)
	if _, err := rand.Read(srvNonceBytes); err != nil {
		t.Fatalf("rand.Read server nonce: %v", err)
	}
	combinedNonce := attrs['r'] + base64.StdEncoding.EncodeToString(srvNonceBytes)
	serverFirst := "r=" + combinedNonce + ",s=" + s.saltB64 + ",i=" + itoa(s.iterations)
	if s.appendExt {
		serverFirst += ",x=optional-ext"
	}

	clientFinal, err := respond(serverFirst)
	if err != nil {
		return "", err
	}

	idx := strings.LastIndex(clientFinal, ",p=")
	if idx < 0 {
		t.Fatalf("mock server missing proof in %q", clientFinal)
	}
	clientFinalWithoutProof := clientFinal[:idx]
	cfAttrs, err := parseSCRAMAttributes(clientFinal)
	if err != nil {
		t.Fatalf("mock server parse clientFinal: %v", err)
	}
	if cfAttrs['c'] != "biws" {
		t.Fatalf("mock server unexpected channel binding %q", cfAttrs['c'])
	}
	if cfAttrs['r'] != combinedNonce {
		t.Fatalf("mock server nonce mismatch: got %q, want %q", cfAttrs['r'], combinedNonce)
	}

	proof, err := base64.StdEncoding.DecodeString(cfAttrs['p'])
	if err != nil {
		t.Fatalf("mock server decode proof: %v", err)
	}

	authMessage := clientFirstBare + "," + serverFirst + "," + clientFinalWithoutProof
	clientSigMac := hmac.New(sha256.New, s.storedKey)
	clientSigMac.Write([]byte(authMessage))
	clientSig := clientSigMac.Sum(nil)

	recoveredClientKey := make([]byte, len(proof))
	for i := range proof {
		recoveredClientKey[i] = proof[i] ^ clientSig[i]
	}
	recoveredStored := sha256.Sum256(recoveredClientKey)
	if subtle.ConstantTimeCompare(recoveredStored[:], s.storedKey) != 1 {
		return "e=invalid-proof", nil
	}

	srvSigMac := hmac.New(sha256.New, s.serverKey)
	srvSigMac.Write([]byte(authMessage))
	serverFinal := "v=" + base64.StdEncoding.EncodeToString(srvSigMac.Sum(nil))
	if s.appendExt {
		serverFinal += ",x=done"
	}
	return serverFinal, nil
}

func itoa(n int) string {
	return string(bytes.TrimSpace([]byte(
		func() string {
			if n == 0 {
				return "0"
			}
			var buf [20]byte
			i := len(buf)
			for n > 0 {
				i--
				buf[i] = byte('0' + n%10)
				n /= 10
			}
			return string(buf[i:])
		}(),
	)))
}

func TestSCRAM_FullHandshakeMockServer(t *testing.T) {
	t.Parallel()

	t.Run("success_with_escaped_user_and_password", func(t *testing.T) {
		t.Parallel()
		const user = "alice=admin,1"
		const pass = "p@ss=w0rd,!\u00A0secret"

		srv := newMockSCRAMServer(t, user, pass, 4096)
		srv.appendExt = true

		client, err := NewSCRAMClient(user, pass)
		if err != nil {
			t.Fatalf("NewSCRAMClient: %v", err)
		}
		cFirst, err := client.ClientFirst()
		if err != nil {
			t.Fatalf("ClientFirst: %v", err)
		}
		if !strings.HasPrefix(cFirst, "n,,n=alice=3Dadmin=2C1,r=") {
			t.Fatalf("unexpected escaped ClientFirst: %q", cFirst)
		}

		sFinal, err := srv.handshake(t, cFirst, client.Step)
		if err != nil {
			t.Fatalf("handshake Step: %v", err)
		}
		if err := client.VerifyServerFinal(sFinal); err != nil {
			t.Fatalf("VerifyServerFinal: %v", err)
		}
	})

	t.Run("empty_username_pg_compat", func(t *testing.T) {
		t.Parallel()
		srv := newMockSCRAMServer(t, "", "pgpass", 4096)
		client, err := NewSCRAMClient("", "pgpass")
		if err != nil {
			t.Fatalf("NewSCRAMClient: %v", err)
		}
		cFirst, err := client.ClientFirst()
		if err != nil {
			t.Fatalf("ClientFirst: %v", err)
		}
		if !strings.HasPrefix(cFirst, "n,,n=,r=") {
			t.Fatalf("expected empty n=, got %q", cFirst)
		}
		sFinal, err := srv.handshake(t, cFirst, client.Step)
		if err != nil {
			t.Fatalf("Step: %v", err)
		}
		if err := client.VerifyServerFinal(sFinal); err != nil {
			t.Fatalf("VerifyServerFinal: %v", err)
		}
	})

	t.Run("wrong_password_rejected_by_server", func(t *testing.T) {
		t.Parallel()
		srv := newMockSCRAMServer(t, "bob", "correct-password", 4096)
		client, err := NewSCRAMClient("bob", "wrong-password")
		if err != nil {
			t.Fatalf("NewSCRAMClient: %v", err)
		}
		cFirst, err := client.ClientFirst()
		if err != nil {
			t.Fatalf("ClientFirst: %v", err)
		}
		sFinal, err := srv.handshake(t, cFirst, client.Step)
		if err != nil {
			t.Fatalf("Step: %v", err)
		}
		err = client.VerifyServerFinal(sFinal)
		if !errors.Is(err, ErrSCRAMServerError) {
			t.Fatalf("VerifyServerFinal err = %v, want %v", err, ErrSCRAMServerError)
		}
		var se *SCRAMServerError
		if !errors.As(err, &se) || se.Reason != "invalid-proof" {
			t.Fatalf("unexpected SCRAMServerError: %#v", err)
		}
	})

	t.Run("random_nonces_unique_and_valid", func(t *testing.T) {
		t.Parallel()
		seen := make(map[string]bool)
		for i := 0; i < 16; i++ {
			c, err := NewSCRAMClient("u", "p")
			if err != nil {
				t.Fatalf("NewSCRAMClient: %v", err)
			}
			first, err := c.ClientFirst()
			if err != nil {
				t.Fatalf("ClientFirst: %v", err)
			}
			_, nonce, ok := strings.Cut(first, ",r=")
			if !ok || !isValidSCRAMNonce(nonce) {
				t.Fatalf("invalid generated nonce in %q", first)
			}
			if seen[nonce] {
				t.Fatalf("duplicate random nonce generated: %q", nonce)
			}
			seen[nonce] = true
		}
	})
}

func TestSCRAM_TamperedServerProofRejection(t *testing.T) {
	t.Parallel()

	setupToFinal := func(t *testing.T) (*SCRAMClient, string) {
		t.Helper()
		client, err := NewSCRAMClient("user", "pencil", WithNonce("rOprNGfwEbeRWgbNEkqO"))
		if err != nil {
			t.Fatalf("NewSCRAMClient: %v", err)
		}
		if _, err := client.ClientFirst(); err != nil {
			t.Fatalf("ClientFirst: %v", err)
		}
		const serverFirst = "r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096"
		if _, err := client.Step(serverFirst); err != nil {
			t.Fatalf("Step: %v", err)
		}
		return client, "6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4="
	}

	t.Run("one_bit_flipped", func(t *testing.T) {
		t.Parallel()
		client, validB64 := setupToFinal(t)
		sig, err := base64.StdEncoding.DecodeString(validB64)
		if err != nil {
			t.Fatalf("decode: %v", err)
		}
		sig[0] ^= 0x01
		tampered := "v=" + base64.StdEncoding.EncodeToString(sig)
		if err := client.VerifyServerFinal(tampered); !errors.Is(err, ErrInvalidServerSignature) {
			t.Fatalf("VerifyServerFinal err = %v, want %v", err, ErrInvalidServerSignature)
		}
		// Terminal failure: re-calling with the genuine verifier must still fail.
		if err := client.VerifyServerFinal("v=" + validB64); !errors.Is(err, ErrInvalidSCRAMState) {
			t.Fatalf("retry after failure err = %v, want %v", err, ErrInvalidSCRAMState)
		}
	})

	t.Run("wrong_length", func(t *testing.T) {
		t.Parallel()
		client, _ := setupToFinal(t)
		if err := client.VerifyServerFinal("v=AAAA"); !errors.Is(err, ErrInvalidServerSignature) {
			t.Fatalf("err = %v, want %v", err, ErrInvalidServerSignature)
		}
	})

	t.Run("malformed_final_messages", func(t *testing.T) {
		t.Parallel()
		badFinals := []struct {
			msg  string
			want error
		}{
			{msg: "", want: ErrInvalidServerMessage},
			{msg: "v=", want: ErrInvalidServerMessage},
			{msg: "v=***", want: ErrInvalidServerMessage},
			{msg: "x=foo", want: ErrInvalidServerMessage},
			{msg: "v=AAAA,e=bad", want: ErrInvalidServerMessage},
		}
		for _, tc := range badFinals {
			client, _ := setupToFinal(t)
			if err := client.VerifyServerFinal(tc.msg); !errors.Is(err, tc.want) {
				t.Fatalf("VerifyServerFinal(%q) err = %v, want %v", tc.msg, err, tc.want)
			}
		}
	})
}

func TestSCRAM_BadNonceAndIterationRejection(t *testing.T) {
	t.Parallel()

	const clientNonce = "clientNonce123456"
	const validSalt = "W22ZaJ0SNY7soEsUEjb6gQ=="

	badServerFirst := []struct {
		name string
		msg  string
		want error
	}{
		{
			name: "nonce_no_server_suffix",
			msg:  "r=" + clientNonce + ",s=" + validSalt + ",i=4096",
			want: ErrInvalidNonce,
		},
		{
			name: "nonce_wrong_prefix",
			msg:  "r=otherNonce123456srv,s=" + validSalt + ",i=4096",
			want: ErrInvalidNonce,
		},
		{
			name: "nonce_contains_space",
			msg:  "r=" + clientNonce + " srv,s=" + validSalt + ",i=4096",
			want: ErrInvalidNonce,
		},
		{
			name: "nonce_contains_control",
			msg:  "r=" + clientNonce + "\x01srv,s=" + validSalt + ",i=4096",
			want: ErrInvalidNonce,
		},
		{
			name: "missing_nonce",
			msg:  "s=" + validSalt + ",i=4096",
			want: ErrInvalidServerMessage,
		},
		{
			name: "iter_zero",
			msg:  "r=" + clientNonce + "srv,s=" + validSalt + ",i=0",
			want: ErrInvalidIterations,
		},
		{
			name: "iter_negative",
			msg:  "r=" + clientNonce + "srv,s=" + validSalt + ",i=-1",
			want: ErrInvalidIterations,
		},
		{
			name: "iter_below_min_1",
			msg:  "r=" + clientNonce + "srv,s=" + validSalt + ",i=1",
			want: ErrInvalidIterations,
		},
		{
			name: "iter_below_min_4095",
			msg:  "r=" + clientNonce + "srv,s=" + validSalt + ",i=4095",
			want: ErrInvalidIterations,
		},
		{
			name: "iter_above_max",
			msg:  "r=" + clientNonce + "srv,s=" + validSalt + ",i=2000001",
			want: ErrInvalidIterations,
		},
		{
			name: "iter_leading_zero",
			msg:  "r=" + clientNonce + "srv,s=" + validSalt + ",i=04096",
			want: ErrInvalidIterations,
		},
		{
			name: "iter_plus_sign",
			msg:  "r=" + clientNonce + "srv,s=" + validSalt + ",i=+4096",
			want: ErrInvalidIterations,
		},
		{
			name: "iter_non_numeric",
			msg:  "r=" + clientNonce + "srv,s=" + validSalt + ",i=abc",
			want: ErrInvalidIterations,
		},
		{
			name: "missing_iter",
			msg:  "r=" + clientNonce + "srv,s=" + validSalt,
			want: ErrInvalidIterations,
		},
		{
			name: "empty_salt",
			msg:  "r=" + clientNonce + "srv,s=,i=4096",
			want: ErrInvalidSalt,
		},
		{
			name: "bad_base64_salt",
			msg:  "r=" + clientNonce + "srv,s=not!base64,i=4096",
			want: ErrInvalidSalt,
		},
		{
			name: "mandatory_extension",
			msg:  "m=ext,r=" + clientNonce + "srv,s=" + validSalt + ",i=4096",
			want: ErrUnsupportedExtension,
		},
		{
			name: "duplicate_key",
			msg:  "r=" + clientNonce + "srv,r=" + clientNonce + "srv2,s=" + validSalt + ",i=4096",
			want: ErrInvalidServerMessage,
		},
		{
			name: "empty_server_first",
			msg:  "",
			want: ErrInvalidServerMessage,
		},
	}

	for _, tc := range badServerFirst {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			client, err := NewSCRAMClient("user", "pass", WithNonce(clientNonce))
			if err != nil {
				t.Fatalf("NewSCRAMClient: %v", err)
			}
			if _, err := client.ClientFirst(); err != nil {
				t.Fatalf("ClientFirst: %v", err)
			}
			if _, err := client.Step(tc.msg); !errors.Is(err, tc.want) {
				t.Fatalf("Step(%q) err = %v, want %v", tc.msg, err, tc.want)
			}
		})
	}

	t.Run("custom_iteration_bounds", func(t *testing.T) {
		t.Parallel()
		c1, err := NewSCRAMClient("u", "p", WithNonce(clientNonce), WithMinIterations(100), WithMaxIterations(500))
		if err != nil {
			t.Fatalf("NewSCRAMClient: %v", err)
		}
		_, _ = c1.ClientFirst()
		if _, err := c1.Step("r=" + clientNonce + "srv,s=" + validSalt + ",i=99"); !errors.Is(err, ErrInvalidIterations) {
			t.Fatalf("below custom min err = %v, want %v", err, ErrInvalidIterations)
		}

		c2, err := NewSCRAMClient("u", "p", WithNonce(clientNonce), WithMinIterations(100), WithMaxIterations(500))
		if err != nil {
			t.Fatalf("NewSCRAMClient: %v", err)
		}
		_, _ = c2.ClientFirst()
		if _, err := c2.Step("r=" + clientNonce + "srv,s=" + validSalt + ",i=501"); !errors.Is(err, ErrInvalidIterations) {
			t.Fatalf("above custom max err = %v, want %v", err, ErrInvalidIterations)
		}

		c3, err := NewSCRAMClient("u", "p", WithNonce(clientNonce), WithMinIterations(100), WithMaxIterations(500))
		if err != nil {
			t.Fatalf("NewSCRAMClient: %v", err)
		}
		_, _ = c3.ClientFirst()
		if _, err := c3.Step("r=" + clientNonce + "srv,s=" + validSalt + ",i=200"); err != nil {
			t.Fatalf("within custom bounds unexpected error: %v", err)
		}
	})

	t.Run("invalid_options_and_state_machine", func(t *testing.T) {
		t.Parallel()
		if _, err := NewSCRAMClient("u", "p", WithNonce("bad,nonce")); !errors.Is(err, ErrInvalidNonce) {
			t.Fatalf("WithNonce comma err = %v, want %v", err, ErrInvalidNonce)
		}
		if _, err := NewSCRAMClient("u", "p", WithMinIterations(0)); !errors.Is(err, ErrInvalidIterations) {
			t.Fatalf("WithMinIterations(0) err = %v, want %v", err, ErrInvalidIterations)
		}
		if _, err := NewSCRAMClient("u", "p", WithMinIterations(5000), WithMaxIterations(4000)); !errors.Is(err, ErrInvalidIterations) {
			t.Fatalf("min > max err = %v, want %v", err, ErrInvalidIterations)
		}

		var zero SCRAMClient
		if _, err := zero.ClientFirst(); !errors.Is(err, ErrInvalidSCRAMState) {
			t.Fatalf("zero ClientFirst err = %v, want %v", err, ErrInvalidSCRAMState)
		}

		c, err := NewSCRAMClient("u", "p", WithNonce(clientNonce))
		if err != nil {
			t.Fatalf("NewSCRAMClient: %v", err)
		}
		if _, err := c.Step("r=" + clientNonce + "srv,s=" + validSalt + ",i=4096"); !errors.Is(err, ErrInvalidSCRAMState) {
			t.Fatalf("Step before ClientFirst err = %v, want %v", err, ErrInvalidSCRAMState)
		}
		if err := c.VerifyServerFinal("v=AAAA"); !errors.Is(err, ErrInvalidSCRAMState) {
			t.Fatalf("VerifyServerFinal before Step err = %v, want %v", err, ErrInvalidSCRAMState)
		}
		if _, err := c.ClientFirst(); err != nil {
			t.Fatalf("ClientFirst: %v", err)
		}
		if _, err := c.ClientFirst(); !errors.Is(err, ErrInvalidSCRAMState) {
			t.Fatalf("second ClientFirst err = %v, want %v", err, ErrInvalidSCRAMState)
		}
	})
}

func TestMD5Password(t *testing.T) {
	t.Parallel()

	got := MD5Password("postgres", "secret", [4]byte{0x12, 0x34, 0x56, 0x78})
	const want = "md521561af64619ca746c2a6c4d6cbedb30"
	if got != want {
		t.Fatalf("MD5Password = %q, want %q", got, want)
	}
	if len(got) != 35 || !strings.HasPrefix(got, "md5") {
		t.Fatalf("unexpected MD5Password format %q", got)
	}

	// Ensure password precedes username (swapped arguments must yield a different digest).
	swapped := MD5Password("secret", "postgres", [4]byte{0x12, 0x34, 0x56, 0x78})
	if swapped == got {
		t.Fatalf("expected MD5Password(user, pass) != MD5Password(pass, user)")
	}
}

type testPKI struct {
	caPool       *x509.CertPool
	wrongCAPool  *x509.CertPool
	serverCert   tls.Certificate
	untrustedSrv tls.Certificate
}

func generateTestPKI(t *testing.T, dnsName string) *testPKI {
	t.Helper()

	makeCA := func(cn string) (*x509.Certificate, *ecdsa.PrivateKey, *x509.CertPool) {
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
		pool := x509.NewCertPool()
		pool.AddCert(cert)
		return cert, key, pool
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

	caCert, caKey, caPool := makeCA("pgwire-test-ca")
	badCACert, badCAKey, wrongCAPool := makeCA("pgwire-other-ca")
	return &testPKI{
		caPool:       caPool,
		wrongCAPool:  wrongCAPool,
		serverCert:   makeLeaf(caCert, caKey, dnsName),
		untrustedSrv: makeLeaf(badCACert, badCAKey, dnsName),
	}
}

func readSSLRequestPacket(conn net.Conn) error {
	var pkt [8]byte
	if _, err := io.ReadFull(conn, pkt[:]); err != nil {
		return err
	}
	if gotLen := binary.BigEndian.Uint32(pkt[0:4]); gotLen != 8 {
		return errors.New("unexpected SSLRequest length")
	}
	if gotCode := binary.BigEndian.Uint32(pkt[4:8]); gotCode != SSLRequestCode {
		return errors.New("unexpected SSLRequest code")
	}
	return nil
}

func TestTLS_SSLRequest(t *testing.T) {
	t.Parallel()

	pki := generateTestPKI(t, "db.example.internal")

	t.Run("encode_packet", func(t *testing.T) {
		t.Parallel()
		want := []byte{0x00, 0x00, 0x00, 0x08, 0x04, 0xd2, 0x16, 0x2f}
		if got := EncodeSSLRequest(); !bytes.Equal(got, want) {
			t.Fatalf("EncodeSSLRequest() = %x, want %x", got, want)
		}
	})

	t.Run("upgrade_tls_success_and_cfg_not_mutated", func(t *testing.T) {
		t.Parallel()
		clientConn, serverConn := net.Pipe()
		defer clientConn.Close()

		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer serverConn.Close()
			if err := readSSLRequestPacket(serverConn); err != nil {
				t.Errorf("server readSSLRequestPacket: %v", err)
				return
			}
			if _, err := serverConn.Write([]byte{'S'}); err != nil {
				t.Errorf("server write S: %v", err)
				return
			}
			tlsSrv := tls.Server(serverConn, &tls.Config{
				Certificates: []tls.Certificate{pki.serverCert},
			})
			if err := tlsSrv.Handshake(); err != nil {
				t.Errorf("server TLS handshake: %v", err)
				_ = tlsSrv.Close()
				return
			}
			buf := make([]byte, 4)
			if _, err := io.ReadFull(tlsSrv, buf); err != nil {
				t.Errorf("server read encrypted: %v", err)
				_ = tlsSrv.Close()
				return
			}
			if _, err := tlsSrv.Write([]byte("pong")); err != nil {
				t.Errorf("server write encrypted: %v", err)
			}
			_, _ = io.Copy(io.Discard, tlsSrv)
			_ = tlsSrv.Close()
		}()

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		callerCfg := &tls.Config{
			RootCAs:    pki.caPool,
			ServerName: "db.example.internal",
		}
		tlsCli, err := UpgradeTLS(ctx, clientConn, callerCfg)
		if err != nil {
			t.Fatalf("UpgradeTLS error: %v", err)
		}

		if callerCfg.MinVersion != 0 {
			_ = tlsCli.Close()
			wg.Wait()
			t.Fatalf("UpgradeTLS mutated caller tls.Config.MinVersion to %d", callerCfg.MinVersion)
		}
		if !tlsCli.ConnectionState().HandshakeComplete {
			_ = tlsCli.Close()
			wg.Wait()
			t.Fatalf("expected TLS HandshakeComplete=true")
		}

		if _, err := tlsCli.Write([]byte("ping")); err != nil {
			_ = tlsCli.Close()
			wg.Wait()
			t.Fatalf("client write encrypted: %v", err)
		}
		resp := make([]byte, 4)
		if _, err := io.ReadFull(tlsCli, resp); err != nil {
			_ = tlsCli.Close()
			wg.Wait()
			t.Fatalf("client read encrypted: %v", err)
		}
		if string(resp) != "pong" {
			_ = tlsCli.Close()
			wg.Wait()
			t.Fatalf("encrypted response = %q, want %q", resp, "pong")
		}
		_ = tlsCli.Close()
		wg.Wait()
	})

	t.Run("upgrade_tls_server_rejects_N", func(t *testing.T) {
		t.Parallel()
		clientConn, serverConn := net.Pipe()
		defer clientConn.Close()

		go func() {
			defer serverConn.Close()
			_ = readSSLRequestPacket(serverConn)
			_, _ = serverConn.Write([]byte{'N'})
		}()

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		_, err := UpgradeTLS(ctx, clientConn, &tls.Config{RootCAs: pki.caPool, ServerName: "db.example.internal"})
		if !errors.Is(err, ErrSSLNotSupported) {
			t.Fatalf("UpgradeTLS err = %v, want %v", err, ErrSSLNotSupported)
		}
	})

	t.Run("negotiate_disable_and_allow", func(t *testing.T) {
		t.Parallel()
		for _, mode := range []SSLMode{SSLDisable, SSLAllow} {
			clientConn, serverConn := net.Pipe()
			go func() {
				defer serverConn.Close()
				buf := make([]byte, 5)
				_, _ = io.ReadFull(serverConn, buf)
				_, _ = serverConn.Write(buf)
			}()

			gotConn, err := NegotiateTLS(context.Background(), clientConn, mode, nil)
			if err != nil {
				t.Fatalf("NegotiateTLS(%s) err: %v", mode, err)
			}
			if _, isTLS := gotConn.(*tls.Conn); isTLS {
				t.Fatalf("NegotiateTLS(%s) unexpectedly upgraded to TLS", mode)
			}
			_, _ = gotConn.Write([]byte("hello"))
			echo := make([]byte, 5)
			if _, err := io.ReadFull(gotConn, echo); err != nil {
				t.Fatalf("plaintext echo err: %v", err)
			}
			if string(echo) != "hello" {
				t.Fatalf("echo = %q, want hello", echo)
			}
			_ = gotConn.Close()
		}
	})

	t.Run("negotiate_prefer_fallback_to_plaintext", func(t *testing.T) {
		t.Parallel()
		clientConn, serverConn := net.Pipe()
		defer clientConn.Close()

		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer serverConn.Close()
			if err := readSSLRequestPacket(serverConn); err != nil {
				t.Errorf("readSSLRequestPacket: %v", err)
				return
			}
			_, _ = serverConn.Write([]byte{'N'})
			buf := make([]byte, 5)
			if _, err := io.ReadFull(serverConn, buf); err != nil {
				t.Errorf("read plaintext fallback: %v", err)
				return
			}
			_, _ = serverConn.Write(buf)
		}()

		gotConn, err := NegotiateTLS(context.Background(), clientConn, SSLPrefer, nil)
		if err != nil {
			t.Fatalf("NegotiateTLS(prefer) err: %v", err)
		}
		if _, isTLS := gotConn.(*tls.Conn); isTLS {
			t.Fatalf("expected plaintext fallback connection, got *tls.Conn")
		}
		_, _ = gotConn.Write([]byte("plain"))
		echo := make([]byte, 5)
		if _, err := io.ReadFull(gotConn, echo); err != nil {
			t.Fatalf("read fallback echo: %v", err)
		}
		if string(echo) != "plain" {
			t.Fatalf("fallback echo = %q, want plain", echo)
		}
		wg.Wait()
	})

	serveTLSHandshake := func(wg *sync.WaitGroup, s net.Conn, cert tls.Certificate) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer s.Close()
			if err := readSSLRequestPacket(s); err != nil {
				return
			}
			if _, err := s.Write([]byte{'S'}); err != nil {
				return
			}
			srv := tls.Server(s, &tls.Config{Certificates: []tls.Certificate{cert}})
			if err := srv.Handshake(); err == nil {
				// Drain client CloseNotify before closing so net.Pipe doesn't block for 5s.
				_, _ = io.Copy(io.Discard, srv)
			}
			_ = srv.Close()
		}()
	}

	t.Run("negotiate_require_rejects_N_and_accepts_S", func(t *testing.T) {
		t.Parallel()
		c1, s1 := net.Pipe()
		defer c1.Close()
		go func() {
			defer s1.Close()
			_ = readSSLRequestPacket(s1)
			_, _ = s1.Write([]byte{'N'})
		}()
		if _, err := NegotiateTLS(context.Background(), c1, SSLRequire, nil); !errors.Is(err, ErrSSLNotSupported) {
			t.Fatalf("NegotiateTLS(require) on N err = %v, want %v", err, ErrSSLNotSupported)
		}

		c2, s2 := net.Pipe()
		defer c2.Close()
		var wg sync.WaitGroup
		serveTLSHandshake(&wg, s2, pki.untrustedSrv)
		gotConn, err := NegotiateTLS(context.Background(), c2, SSLRequire, nil)
		if err != nil {
			t.Fatalf("NegotiateTLS(require) on S err: %v", err)
		}
		_ = gotConn.Close()
		wg.Wait()
	})

	t.Run("negotiate_verify_ca", func(t *testing.T) {
		t.Parallel()
		// Trusted CA + wrong ServerName must SUCCEED in verify-ca mode.
		c1, s1 := net.Pipe()
		defer c1.Close()
		var wg sync.WaitGroup
		serveTLSHandshake(&wg, s1, pki.serverCert)
		gotConn, err := NegotiateTLS(context.Background(), c1, SSLVerifyCA, &tls.Config{
			RootCAs:    pki.caPool,
			ServerName: "wrong.example.internal",
		})
		if err != nil {
			t.Fatalf("NegotiateTLS(verify-ca) with trusted CA failed: %v", err)
		}
		_ = gotConn.Close()
		wg.Wait()

		// Untrusted CA must FAIL in verify-ca mode.
		c2, s2 := net.Pipe()
		defer c2.Close()
		serveTLSHandshake(&wg, s2, pki.untrustedSrv)
		if _, err := NegotiateTLS(context.Background(), c2, SSLVerifyCA, &tls.Config{
			RootCAs: pki.caPool,
		}); err == nil {
			t.Fatalf("expected verify-ca to reject untrusted CA")
		}
		_ = c2.Close()
		wg.Wait()
	})

	t.Run("negotiate_verify_full", func(t *testing.T) {
		t.Parallel()
		// Matching ServerName + trusted CA -> succeeds.
		c1, s1 := net.Pipe()
		defer c1.Close()
		var wg sync.WaitGroup
		serveTLSHandshake(&wg, s1, pki.serverCert)
		gotConn, err := NegotiateTLS(context.Background(), c1, SSLVerifyFull, &tls.Config{
			RootCAs:            pki.caPool,
			ServerName:         "db.example.internal",
			InsecureSkipVerify: true, // verify-full must force verification on
		})
		if err != nil {
			t.Fatalf("NegotiateTLS(verify-full) failed: %v", err)
		}
		_ = gotConn.Close()
		wg.Wait()

		// Mismatched ServerName -> fails.
		c2, s2 := net.Pipe()
		defer c2.Close()
		serveTLSHandshake(&wg, s2, pki.serverCert)
		if _, err := NegotiateTLS(context.Background(), c2, SSLVerifyFull, &tls.Config{
			RootCAs:    pki.caPool,
			ServerName: "wrong.example.internal",
		}); err == nil {
			t.Fatalf("expected verify-full to reject hostname mismatch")
		}
		_ = c2.Close()
		wg.Wait()

		// Missing ServerName -> fails before handshake.
		c3, s3 := net.Pipe()
		defer c3.Close()
		go func() {
			defer s3.Close()
			_ = readSSLRequestPacket(s3)
			_, _ = s3.Write([]byte{'S'})
		}()
		if _, err := NegotiateTLS(context.Background(), c3, SSLVerifyFull, &tls.Config{
			RootCAs: pki.caPool,
		}); err == nil {
			t.Fatalf("expected verify-full without ServerName to fail")
		}
	})

	t.Run("invalid_mode_and_protocol_errors", func(t *testing.T) {
		t.Parallel()
		c1, s1 := net.Pipe()
		defer c1.Close()
		defer s1.Close()
		if _, err := NegotiateTLS(context.Background(), c1, SSLMode("bogus"), nil); !errors.Is(err, ErrInvalidSSLMode) {
			t.Fatalf("err = %v, want %v", err, ErrInvalidSSLMode)
		}

		c2, s2 := net.Pipe()
		defer c2.Close()
		go func() {
			defer s2.Close()
			_ = readSSLRequestPacket(s2)
			_, _ = s2.Write([]byte{'E'})
		}()
		if _, err := SendSSLRequest(context.Background(), c2); !errors.Is(err, ErrInvalidSSLResponse) {
			t.Fatalf("unexpected byte err = %v, want %v", err, ErrInvalidSSLResponse)
		}

		c3, s3 := net.Pipe()
		defer c3.Close()
		go func() {
			_ = readSSLRequestPacket(s3)
			_ = s3.Close()
		}()
		if _, err := SendSSLRequest(context.Background(), c3); err == nil {
			t.Fatalf("expected EOF error on closed server")
		}
	})

	t.Run("context_cancellation", func(t *testing.T) {
		t.Parallel()
		c, s := net.Pipe()
		defer c.Close()
		defer s.Close()

		ctx, cancel := context.WithCancel(context.Background())
		go func() {
			_ = readSSLRequestPacket(s)
			// Stall without sending 'S' or 'N' until client cancels ctx.
			time.Sleep(25 * time.Millisecond)
			cancel()
		}()

		_, err := SendSSLRequest(ctx, c)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("SendSSLRequest cancelled err = %v, want %v", err, context.Canceled)
		}
	})
}

func TestSCRAMAndSASLPrepEdgeBounds(t *testing.T) {
	t.Parallel()

	// Zero-value SCRAMClient must return ErrInvalidSCRAMState across all lifecycle methods.
	var zero SCRAMClient
	if _, err := zero.ClientFirst(); !errors.Is(err, ErrInvalidSCRAMState) {
		t.Fatalf("zero.ClientFirst() err = %v, want ErrInvalidSCRAMState", err)
	}
	if _, err := zero.Step("r=a,s=Yg==,i=4096"); !errors.Is(err, ErrInvalidSCRAMState) {
		t.Fatalf("zero.Step() err = %v, want ErrInvalidSCRAMState", err)
	}
	if err := zero.VerifyServerFinal("v=AAAA"); !errors.Is(err, ErrInvalidSCRAMState) {
		t.Fatalf("zero.VerifyServerFinal() err = %v, want ErrInvalidSCRAMState", err)
	}

	// Oversized invalid UTF-8 must still report ErrInvalidUTF8 rather than ErrProhibitedCharacter.
	badLongUTF8 := strings.Repeat("\xff", 65537)
	if _, err := SASLPrep(badLongUTF8); !errors.Is(err, ErrInvalidUTF8) {
		t.Fatalf("SASLPrep(65537 invalid UTF-8) err = %v, want ErrInvalidUTF8", err)
	}
	if _, err := EscapeSASLName(badLongUTF8); !errors.Is(err, ErrInvalidUTF8) {
		t.Fatalf("EscapeSASLName(65537 invalid UTF-8) err = %v, want ErrInvalidUTF8", err)
	}

	// EscapeSASLName expansion past 64 KiB must succeed without truncation.
	esc, err := EscapeSASLName(strings.Repeat("=", 21846))
	if err != nil {
		t.Fatalf("EscapeSASLName(21846 '=') err = %v", err)
	}
	if len(esc) != 65538 || esc != strings.Repeat("=3D", 21846) {
		t.Fatalf("EscapeSASLName(21846 '=') len = %d, want 65538 exact expansion", len(esc))
	}

	// Valid UTF-8 > 64 KiB in SASLPrep must succeed without truncation.
	longValid := strings.Repeat("a", 70000)
	prepped, err := SASLPrep(longValid)
	if err != nil || prepped != longValid {
		t.Fatalf("SASLPrep(70000 'a') len=%d err=%v", len(prepped), err)
	}

	// 4096-byte username + 4096-byte nonce must not silently truncate in ClientFirst.
	u4k := strings.Repeat("a", 4096)
	n4k := strings.Repeat("b", 4096)
	c4k, err := NewSCRAMClient(u4k, "p", WithNonce(n4k))
	if err != nil {
		t.Fatalf("NewSCRAMClient(4096, 4096) err = %v", err)
	}
	cf4k, err := c4k.ClientFirst()
	if err != nil {
		t.Fatalf("ClientFirst(4096, 4096) err = %v", err)
	}
	wantCF4k := "n,,n=" + u4k + ",r=" + n4k
	if cf4k != wantCF4k {
		t.Fatalf("ClientFirst(4096, 4096) len = %d, want %d", len(cf4k), len(wantCF4k))
	}

	// 5000-byte username must succeed end-to-end in NewSCRAMClient & ClientFirst.
	u5k := strings.Repeat("a", 5000)
	c5k, err := NewSCRAMClient(u5k, "p", WithNonce("clientNonce123"))
	if err != nil {
		t.Fatalf("NewSCRAMClient(5000) err = %v", err)
	}
	cf5k, err := c5k.ClientFirst()
	if err != nil {
		t.Fatalf("ClientFirst(5000) err = %v", err)
	}
	if cf5k != "n,,n="+u5k+",r=clientNonce123" {
		t.Fatalf("ClientFirst(5000) mismatch, len=%d", len(cf5k))
	}
}
