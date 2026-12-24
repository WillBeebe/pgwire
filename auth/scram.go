package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"

	"github.com/WillBeebe/pgwire/auth/internal/fariauth"
)

const (
	// MechanismSCRAMSHA256 is the SASL mechanism name for SCRAM-SHA-256.
	MechanismSCRAMSHA256 = "SCRAM-SHA-256"

	// DefaultMinSCRAMIterations is the minimum iteration count accepted by default (RFC 7677).
	DefaultMinSCRAMIterations = 4096
	// DefaultMaxSCRAMIterations bounds server-requested PBKDF2 iterations against CPU DoS.
	DefaultMaxSCRAMIterations = 2_000_000

	scramClientNonceBytes = 24
)

var (
	// ErrInvalidSCRAMState indicates a SCRAMClient method was called out of order or uninitialized.
	ErrInvalidSCRAMState = errors.New("auth: invalid SCRAM client state")
	// ErrInvalidServerMessage indicates a malformed SCRAM server message.
	ErrInvalidServerMessage = errors.New("auth: malformed SCRAM server message")
	// ErrInvalidNonce indicates an invalid or mismatched SCRAM nonce.
	ErrInvalidNonce = errors.New("auth: invalid SCRAM nonce")
	// ErrInvalidSalt indicates a malformed or empty SCRAM salt.
	ErrInvalidSalt = errors.New("auth: invalid SCRAM salt")
	// ErrInvalidIterations indicates an invalid or out-of-bounds SCRAM iteration count.
	ErrInvalidIterations = errors.New("auth: invalid SCRAM iteration count")
	// ErrInvalidServerSignature indicates the server proof failed constant-time verification.
	ErrInvalidServerSignature = errors.New("auth: invalid SCRAM server signature")
	// ErrUnsupportedExtension indicates the server sent an unsupported mandatory extension.
	ErrUnsupportedExtension = errors.New("auth: unsupported SCRAM mandatory extension")
	// ErrSCRAMServerError indicates the server rejected authentication with an e= attribute.
	ErrSCRAMServerError = errors.New("auth: SCRAM server error")
)

// SCRAMServerError represents a SCRAM server-final error response (e=<value>).
type SCRAMServerError struct {
	Reason string
}

func (e *SCRAMServerError) Error() string {
	return "auth: SCRAM server error: " + e.Reason
}

func (e *SCRAMServerError) Is(target error) bool {
	return target == ErrSCRAMServerError
}

func mapFariAuthErr(e fariauth.AuthErr, serverReason, ctx string) error {
	switch e.Tag {
	case "AuthOk":
		return nil
	case "AuthInvalidPBKDF2Params":
		return fmt.Errorf("%w: %s", ErrInvalidPBKDF2Params, ctx)
	case "AuthInvalidUTF8":
		return ErrInvalidUTF8
	case "AuthProhibitedCharacter":
		return fmt.Errorf("%w: %s", ErrProhibitedCharacter, ctx)
	case "AuthInvalidSCRAMState":
		return ErrInvalidSCRAMState
	case "AuthInvalidServerMessage":
		return fmt.Errorf("%w: %s", ErrInvalidServerMessage, ctx)
	case "AuthInvalidNonce":
		return fmt.Errorf("%w: %s", ErrInvalidNonce, ctx)
	case "AuthInvalidSalt":
		return fmt.Errorf("%w: %s", ErrInvalidSalt, ctx)
	case "AuthInvalidIterations":
		return fmt.Errorf("%w: %s", ErrInvalidIterations, ctx)
	case "AuthInvalidServerSignature":
		return ErrInvalidServerSignature
	case "AuthUnsupportedExtension":
		return ErrUnsupportedExtension
	case "AuthSCRAMServerError":
		return &SCRAMServerError{Reason: serverReason}
	case "AuthSSLNotSupported":
		return ErrSSLNotSupported
	case "AuthInvalidSSLMode":
		return fmt.Errorf("%w: %q", ErrInvalidSSLMode, ctx)
	case "AuthInvalidSSLResponse":
		return fmt.Errorf("%w: %s", ErrInvalidSSLResponse, ctx)
	case "AuthMissingServerName":
		return errors.New("auth: verify-full requires ServerName in tls.Config")
	case "AuthInputTooLong":
		return fmt.Errorf("%w: %s exceeds maximum length", ErrInvalidServerMessage, ctx)
	default:
		return fmt.Errorf("%w: %s", ErrInvalidServerMessage, e.Tag)
	}
}

// SCRAMOption configures a SCRAMClient.
type SCRAMOption func(*scramOptions)

type scramOptions struct {
	nonce         string
	nonceSet      bool
	minIterations int
	maxIterations int
}

// WithNonce overrides random client nonce generation (primarily for deterministic test vectors).
func WithNonce(nonce string) SCRAMOption {
	return func(o *scramOptions) {
		o.nonce = nonce
		o.nonceSet = true
	}
}

// WithMinIterations overrides the minimum accepted server iteration count (must be >= 1).
func WithMinIterations(min int) SCRAMOption {
	return func(o *scramOptions) {
		o.minIterations = min
	}
}

// WithMaxIterations overrides the maximum accepted server iteration count.
func WithMaxIterations(max int) SCRAMOption {
	return func(o *scramOptions) {
		o.maxIterations = max
	}
}

// SCRAMClient implements an RFC 5802 / RFC 7677 SCRAM-SHA-256 client state machine.
// A SCRAMClient instance represents one authentication handshake and is not safe
// for concurrent use without external synchronization.
type SCRAMClient struct {
	state           fariauth.SCRAMState
	escapedUser     string
	password        string
	clientNonce     string
	clientFirstBare string
	serverSignature []byte
	minIterations   int
	maxIterations   int
}

// NewSCRAMClient creates a new SCRAM-SHA-256 client for username and password.
// Both username and password are prepared with SASLPrep, and the username is
// escaped per RFC 5802 Section 5.1.
func NewSCRAMClient(username, password string, opts ...SCRAMOption) (*SCRAMClient, error) {
	cfg := scramOptions{
		minIterations: DefaultMinSCRAMIterations,
		maxIterations: DefaultMaxSCRAMIterations,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	optErr, err := fariauth.TryValidateScramOptions(int64(cfg.minIterations), int64(cfg.maxIterations), cfg.nonceSet, cfg.nonce)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidNonce, err)
	}
	if mapped := mapFariAuthErr(optErr, "", fmt.Sprintf("min=%d max=%d", cfg.minIterations, cfg.maxIterations)); mapped != nil {
		return nil, mapped
	}

	escapedUser, err := EscapeSASLName(username)
	if err != nil {
		return nil, err
	}
	if _, err := fariauth.TryValidateScramUser(escapedUser); err != nil {
		return nil, fmt.Errorf("auth: escaped username exceeds maximum SCRAM length: %v", err)
	}
	preppedPass, err := SASLPrep(password)
	if err != nil {
		return nil, err
	}

	nonce := cfg.nonce
	if !cfg.nonceSet {
		nonce, err = generateSCRAMNonce()
		if err != nil {
			return nil, err
		}
	}

	return &SCRAMClient{
		state:         fariauth.SCRAMState_ScramInit(),
		escapedUser:   escapedUser,
		password:      preppedPass,
		clientNonce:   nonce,
		minIterations: cfg.minIterations,
		maxIterations: cfg.maxIterations,
	}, nil
}

// ClientFirst builds and returns the RFC 5802 client-first-message.
func (c *SCRAMClient) ClientFirst() (string, error) {
	if c == nil || c.state != fariauth.SCRAMState_ScramInit() {
		return "", ErrInvalidSCRAMState
	}
	out, err := fariauth.TryScramClientFirst(c.state, c.escapedUser, c.clientNonce)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrInvalidSCRAMState, err)
	}
	if mapped := mapFariAuthErr(out.Err, "", "client-first"); mapped != nil {
		return "", mapped
	}
	c.clientFirstBare = out.ClientFirstBare
	c.state = out.NextState
	return out.ClientFirst, nil
}

// Step processes the server-first-message, validates nonce/salt/iterations,
// and produces the client-final-message containing the client proof.
func (c *SCRAMClient) Step(serverFirst string) (string, error) {
	if c == nil || c.state != fariauth.SCRAMState_ScramFirstSent() {
		return "", ErrInvalidSCRAMState
	}
	out, err := fariauth.TryScramParseServerFirst(
		c.state,
		serverFirst,
		c.clientNonce,
		c.clientFirstBare,
		int64(c.minIterations),
		int64(c.maxIterations),
	)
	if err != nil {
		c.state = fariauth.SCRAMState_ScramFailed()
		return "", fmt.Errorf("%w: %v", ErrInvalidServerMessage, err)
	}
	if mapped := mapFariAuthErr(out.Err, "", serverFirst); mapped != nil {
		c.state = out.NextState
		return "", mapped
	}

	salt, err := base64.StdEncoding.DecodeString(out.SaltB64)
	if err != nil || len(salt) == 0 {
		c.state = fariauth.SCRAMState_ScramFailed()
		return "", fmt.Errorf("%w: invalid base64 salt", ErrInvalidSalt)
	}

	saltedPassword, err := PBKDF2SHA256([]byte(c.password), salt, int(out.Iterations), sha256.Size)
	if err != nil {
		c.state = fariauth.SCRAMState_ScramFailed()
		return "", err
	}
	defer zeroBytes(saltedPassword)

	clientKey := hmacSHA256(saltedPassword, []byte("Client Key"))
	defer zeroBytes(clientKey)

	storedKeySum := sha256.Sum256(clientKey)
	storedKey := storedKeySum[:]
	defer zeroBytes(storedKey)

	clientSignature := hmacSHA256(storedKey, []byte(out.AuthMessage))
	defer zeroBytes(clientSignature)

	clientProof := make([]byte, len(clientKey))
	defer zeroBytes(clientProof)
	for i := range clientKey {
		clientProof[i] = clientKey[i] ^ clientSignature[i]
	}

	serverKey := hmacSHA256(saltedPassword, []byte("Server Key"))
	defer zeroBytes(serverKey)

	c.serverSignature = hmacSHA256(serverKey, []byte(out.AuthMessage))
	c.password = "" // clear secret once keys are derived
	c.state = out.NextState

	cfRes, err := fariauth.TryScramBuildClientFinal(out.ClientFinalWithoutProof, base64.StdEncoding.EncodeToString(clientProof))
	if err != nil {
		c.state = fariauth.SCRAMState_ScramFailed()
		return "", fmt.Errorf("%w: %v", ErrInvalidServerMessage, err)
	}
	if !cfRes.Ok {
		c.state = fariauth.SCRAMState_ScramFailed()
		return "", mapFariAuthErr(cfRes.Err, "", "client-final")
	}
	return cfRes.Val, nil
}

// VerifyServerFinal validates the server-final-message using constant-time
// comparison (crypto/subtle) against the expected ServerSignature.
func (c *SCRAMClient) VerifyServerFinal(serverFinal string) error {
	if c == nil || c.state != fariauth.SCRAMState_ScramFinalSent() {
		return ErrInvalidSCRAMState
	}
	out, err := fariauth.TryScramParseServerFinal(c.state, serverFinal)
	if err != nil {
		c.state = fariauth.SCRAMState_ScramFailed()
		return fmt.Errorf("%w: %v", ErrInvalidServerMessage, err)
	}
	if mapped := mapFariAuthErr(out.Err, out.ServerErrReason, "server-final"); mapped != nil {
		c.state = out.NextState
		return mapped
	}

	gotSig, err := base64.StdEncoding.DecodeString(out.VerifierB64)
	if err != nil {
		c.state = fariauth.SCRAMState_ScramFailed()
		return fmt.Errorf("%w: invalid base64 server verifier", ErrInvalidServerMessage)
	}

	if len(c.serverSignature) != sha256.Size || subtle.ConstantTimeCompare(gotSig, c.serverSignature) != 1 {
		c.state = fariauth.SCRAMState_ScramFailed()
		return ErrInvalidServerSignature
	}

	zeroBytes(c.serverSignature)
	c.serverSignature = nil
	c.state = fariauth.SCRAMState_ScramDone()
	return nil
}

func generateSCRAMNonce() (string, error) {
	raw := make([]byte, scramClientNonceBytes)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("auth: generate SCRAM nonce: %w", err)
	}
	return base64.StdEncoding.EncodeToString(raw), nil
}

func isValidSCRAMNonce(nonce string) bool {
	ok, err := fariauth.TryIsValidScramNonce(nonce)
	return err == nil && ok
}

func parseSCRAMAttributes(msg string) (map[byte]string, error) {
	res, err := fariauth.TryParseScramAttributes(msg)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidServerMessage, err)
	}
	if !res.Ok {
		return nil, mapFariAuthErr(res.Err, "", msg)
	}
	attrs := make(map[byte]string, len(res.Val.Entries))
	for _, ent := range res.Val.Entries {
		attrs[ent.Key] = ent.Val
	}
	return attrs, nil
}

func hmacSHA256(key, data []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(data)
	return mac.Sum(nil)
}

func zeroBytes(b []byte) {
	clear(b)
}
