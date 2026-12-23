package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

const (
	// MechanismSCRAMSHA256 is the SASL mechanism name for SCRAM-SHA-256.
	MechanismSCRAMSHA256 = "SCRAM-SHA-256"

	// DefaultMinSCRAMIterations is the minimum iteration count accepted by default (RFC 7677).
	DefaultMinSCRAMIterations = 4096
	// DefaultMaxSCRAMIterations bounds server-requested PBKDF2 iterations against CPU DoS.
	DefaultMaxSCRAMIterations = 2_000_000

	scramClientNonceBytes = 24
	scramGS2Header        = "n,,"
	scramGS2HeaderBase64  = "biws"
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

type scramState uint8

const (
	scramStateUninitialized scramState = iota
	scramStateInit
	scramStateFirstSent
	scramStateFinalSent
	scramStateDone
	scramStateFailed
)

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
	state           scramState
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
	if cfg.minIterations < 1 || cfg.maxIterations < cfg.minIterations {
		return nil, fmt.Errorf("%w: min=%d max=%d", ErrInvalidIterations, cfg.minIterations, cfg.maxIterations)
	}

	escapedUser, err := EscapeSASLName(username)
	if err != nil {
		return nil, err
	}
	preppedPass, err := SASLPrep(password)
	if err != nil {
		return nil, err
	}

	nonce := cfg.nonce
	if cfg.nonceSet {
		if !isValidSCRAMNonce(nonce) {
			return nil, fmt.Errorf("%w: invalid client nonce", ErrInvalidNonce)
		}
	} else {
		nonce, err = generateSCRAMNonce()
		if err != nil {
			return nil, err
		}
	}

	return &SCRAMClient{
		state:         scramStateInit,
		escapedUser:   escapedUser,
		password:      preppedPass,
		clientNonce:   nonce,
		minIterations: cfg.minIterations,
		maxIterations: cfg.maxIterations,
	}, nil
}

// ClientFirst builds and returns the RFC 5802 client-first-message.
func (c *SCRAMClient) ClientFirst() (string, error) {
	if c == nil || c.state != scramStateInit {
		return "", ErrInvalidSCRAMState
	}
	c.clientFirstBare = "n=" + c.escapedUser + ",r=" + c.clientNonce
	c.state = scramStateFirstSent
	return scramGS2Header + c.clientFirstBare, nil
}

// Step processes the server-first-message, validates nonce/salt/iterations,
// and produces the client-final-message containing the client proof.
func (c *SCRAMClient) Step(serverFirst string) (string, error) {
	if c == nil || c.state != scramStateFirstSent {
		return "", ErrInvalidSCRAMState
	}

	attrs, err := parseSCRAMAttributes(serverFirst)
	if err != nil {
		c.state = scramStateFailed
		return "", err
	}

	if _, hasM := attrs['m']; hasM {
		c.state = scramStateFailed
		return "", ErrUnsupportedExtension
	}

	combinedNonce, ok := attrs['r']
	if !ok {
		c.state = scramStateFailed
		return "", fmt.Errorf("%w: missing nonce attribute", ErrInvalidServerMessage)
	}
	if !isValidSCRAMNonce(combinedNonce) {
		c.state = scramStateFailed
		return "", fmt.Errorf("%w: invalid server nonce characters", ErrInvalidNonce)
	}
	if !strings.HasPrefix(combinedNonce, c.clientNonce) || len(combinedNonce) <= len(c.clientNonce) {
		c.state = scramStateFailed
		return "", fmt.Errorf("%w: server nonce must extend client nonce", ErrInvalidNonce)
	}

	saltB64, ok := attrs['s']
	if !ok || saltB64 == "" {
		c.state = scramStateFailed
		return "", fmt.Errorf("%w: missing salt attribute", ErrInvalidSalt)
	}
	salt, err := base64.StdEncoding.DecodeString(saltB64)
	if err != nil || len(salt) == 0 {
		c.state = scramStateFailed
		return "", fmt.Errorf("%w: invalid base64 salt", ErrInvalidSalt)
	}

	iterStr, ok := attrs['i']
	if !ok {
		c.state = scramStateFailed
		return "", fmt.Errorf("%w: missing iteration count", ErrInvalidIterations)
	}
	iter, err := parsePositiveDecimalInt(iterStr)
	if err != nil || iter < c.minIterations || iter > c.maxIterations {
		c.state = scramStateFailed
		return "", fmt.Errorf("%w: %q outside [%d, %d]", ErrInvalidIterations, iterStr, c.minIterations, c.maxIterations)
	}

	saltedPassword, err := PBKDF2SHA256([]byte(c.password), salt, iter, sha256.Size)
	if err != nil {
		c.state = scramStateFailed
		return "", err
	}
	defer zeroBytes(saltedPassword)

	clientKey := hmacSHA256(saltedPassword, []byte("Client Key"))
	defer zeroBytes(clientKey)

	storedKeySum := sha256.Sum256(clientKey)
	storedKey := storedKeySum[:]
	defer zeroBytes(storedKey)

	clientFinalWithoutProof := "c=" + scramGS2HeaderBase64 + ",r=" + combinedNonce
	authMessage := c.clientFirstBare + "," + serverFirst + "," + clientFinalWithoutProof

	clientSignature := hmacSHA256(storedKey, []byte(authMessage))
	defer zeroBytes(clientSignature)

	clientProof := make([]byte, len(clientKey))
	for i := range clientKey {
		clientProof[i] = clientKey[i] ^ clientSignature[i]
	}

	serverKey := hmacSHA256(saltedPassword, []byte("Server Key"))
	defer zeroBytes(serverKey)

	c.serverSignature = hmacSHA256(serverKey, []byte(authMessage))
	c.password = "" // clear secret once keys are derived
	c.state = scramStateFinalSent

	return clientFinalWithoutProof + ",p=" + base64.StdEncoding.EncodeToString(clientProof), nil
}

// VerifyServerFinal validates the server-final-message using constant-time
// comparison (crypto/subtle) against the expected ServerSignature.
func (c *SCRAMClient) VerifyServerFinal(serverFinal string) error {
	if c == nil || c.state != scramStateFinalSent {
		return ErrInvalidSCRAMState
	}

	attrs, err := parseSCRAMAttributes(serverFinal)
	if err != nil {
		c.state = scramStateFailed
		return err
	}

	errMsg, hasErr := attrs['e']
	verifierB64, hasVerifier := attrs['v']
	if hasErr && hasVerifier {
		c.state = scramStateFailed
		return fmt.Errorf("%w: server-final-message has both e and v", ErrInvalidServerMessage)
	}
	if hasErr {
		c.state = scramStateFailed
		return &SCRAMServerError{Reason: errMsg}
	}
	if !hasVerifier || verifierB64 == "" {
		c.state = scramStateFailed
		return fmt.Errorf("%w: missing server verifier", ErrInvalidServerMessage)
	}

	gotSig, err := base64.StdEncoding.DecodeString(verifierB64)
	if err != nil {
		c.state = scramStateFailed
		return fmt.Errorf("%w: invalid base64 server verifier", ErrInvalidServerMessage)
	}

	if len(c.serverSignature) != sha256.Size || subtle.ConstantTimeCompare(gotSig, c.serverSignature) != 1 {
		c.state = scramStateFailed
		return ErrInvalidServerSignature
	}

	zeroBytes(c.serverSignature)
	c.serverSignature = nil
	c.state = scramStateDone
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
	if len(nonce) == 0 {
		return false
	}
	for i := 0; i < len(nonce); i++ {
		b := nonce[i]
		// RFC 5802 printable = %x21-2B / %x2D-7E (excludes comma ',' 0x2C).
		if b < 0x21 || b > 0x7e || b == ',' {
			return false
		}
	}
	return true
}

func parseSCRAMAttributes(msg string) (map[byte]string, error) {
	if msg == "" {
		return nil, fmt.Errorf("%w: empty message", ErrInvalidServerMessage)
	}
	parts := strings.Split(msg, ",")
	attrs := make(map[byte]string, len(parts))
	for _, part := range parts {
		k, v, ok := strings.Cut(part, "=")
		if !ok || len(k) != 1 {
			return nil, fmt.Errorf("%w: invalid attribute %q", ErrInvalidServerMessage, part)
		}
		key := k[0]
		if !((key >= 'a' && key <= 'z') || (key >= 'A' && key <= 'Z')) {
			return nil, fmt.Errorf("%w: invalid attribute key %q", ErrInvalidServerMessage, k)
		}
		if _, dup := attrs[key]; dup {
			return nil, fmt.Errorf("%w: duplicate attribute %q", ErrInvalidServerMessage, k)
		}
		attrs[key] = v
	}
	return attrs, nil
}

func parsePositiveDecimalInt(s string) (int, error) {
	if len(s) == 0 || s[0] == '0' {
		return 0, ErrInvalidIterations
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, ErrInvalidIterations
		}
	}
	v, err := strconv.Atoi(s)
	if err != nil || v < 1 {
		return 0, ErrInvalidIterations
	}
	return v, nil
}

func hmacSHA256(key, data []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(data)
	return mac.Sum(nil)
}

func zeroBytes(b []byte) {
	clear(b)
}
