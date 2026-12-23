package auth

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"time"
)

// SSLRequestCode is the PostgreSQL v3 protocol code for SSL negotiation:
// (1234 << 16) | 5679 = 80877103.
const SSLRequestCode uint32 = 80877103

// SSLMode configures PostgreSQL TLS negotiation behavior.
type SSLMode string

const (
	// SSLDisable disables TLS negotiation and leaves the connection plaintext.
	SSLDisable SSLMode = "disable"
	// SSLAllow leaves an initial connection plaintext (PostgreSQL only falls back to TLS if non-SSL is rejected).
	SSLAllow SSLMode = "allow"
	// SSLPrefer requests TLS via SSLRequest and falls back to plaintext if the server responds 'N'.
	SSLPrefer SSLMode = "prefer"
	// SSLRequire requires TLS via SSLRequest and fails with ErrSSLNotSupported if the server responds 'N'.
	SSLRequire SSLMode = "require"
	// SSLVerifyCA requires TLS and verifies the server certificate chain without hostname matching.
	SSLVerifyCA SSLMode = "verify-ca"
	// SSLVerifyFull requires TLS and verifies both the server certificate chain and ServerName.
	SSLVerifyFull SSLMode = "verify-full"
)

var (
	// ErrSSLNotSupported indicates the PostgreSQL server rejected SSLRequest with 'N'.
	ErrSSLNotSupported = errors.New("auth: server does not support SSL")
	// ErrInvalidSSLMode indicates an unknown SSLMode value.
	ErrInvalidSSLMode = errors.New("auth: invalid SSL mode")
	// ErrInvalidSSLResponse indicates the server sent an unexpected byte in reply to SSLRequest.
	ErrInvalidSSLResponse = errors.New("auth: invalid SSLRequest response")
)

// EncodeSSLRequest returns the 8-byte PostgreSQL v3 SSLRequest packet.
func EncodeSSLRequest() []byte {
	pkt := make([]byte, 8)
	binary.BigEndian.PutUint32(pkt[0:4], 8)
	binary.BigEndian.PutUint32(pkt[4:8], SSLRequestCode)
	return pkt
}

// SendSSLRequest sends the PostgreSQL SSLRequest packet on conn and reads the
// single-byte server response ('S' -> true, 'N' -> false).
func SendSSLRequest(ctx context.Context, conn net.Conn) (bool, error) {
	if conn == nil {
		return false, errors.New("auth: nil connection")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}

	dl, hasDL := ctx.Deadline()
	if hasDL {
		if err := conn.SetDeadline(dl); err != nil {
			return false, err
		}
	}
	stopCancel := context.AfterFunc(ctx, func() {
		_ = conn.SetDeadline(time.Now())
	})
	defer func() {
		stopCancel()
		if hasDL && ctx.Err() == nil {
			_ = conn.SetDeadline(time.Time{})
		}
	}()

	pkt := EncodeSSLRequest()
	if err := writeFull(conn, pkt); err != nil {
		if ctx.Err() != nil {
			return false, ctx.Err()
		}
		return false, fmt.Errorf("auth: write SSLRequest: %w", err)
	}

	var resp [1]byte
	if _, err := io.ReadFull(conn, resp[:]); err != nil {
		if ctx.Err() != nil {
			return false, ctx.Err()
		}
		return false, fmt.Errorf("auth: read SSLRequest response: %w", err)
	}

	switch resp[0] {
	case 'S':
		return true, nil
	case 'N':
		return false, nil
	default:
		return false, fmt.Errorf("%w: 0x%02x", ErrInvalidSSLResponse, resp[0])
	}
}

// UpgradeTLS sends a PostgreSQL SSLRequest on conn and upgrades it via crypto/tls.
// If the server replies 'N', UpgradeTLS returns ErrSSLNotSupported.
// The caller retains ownership of conn and is responsible for closing it on error.
func UpgradeTLS(ctx context.Context, conn net.Conn, cfg *tls.Config) (*tls.Conn, error) {
	supported, err := SendSSLRequest(ctx, conn)
	if err != nil {
		return nil, err
	}
	if !supported {
		return nil, ErrSSLNotSupported
	}
	return handshakeTLS(ctx, conn, cfg)
}

// NegotiateTLS performs PostgreSQL SSL negotiation according to mode.
// Empty mode defaults to SSLPrefer. The caller's cfg is never mutated.
func NegotiateTLS(ctx context.Context, conn net.Conn, mode SSLMode, cfg *tls.Config) (net.Conn, error) {
	if conn == nil {
		return nil, errors.New("auth: nil connection")
	}
	if mode == "" {
		mode = SSLPrefer
	}

	switch mode {
	case SSLDisable, SSLAllow:
		return conn, nil
	case SSLPrefer, SSLRequire, SSLVerifyCA, SSLVerifyFull:
	default:
		return nil, fmt.Errorf("%w: %q", ErrInvalidSSLMode, mode)
	}

	supported, err := SendSSLRequest(ctx, conn)
	if err != nil {
		return nil, err
	}
	if !supported {
		if mode == SSLPrefer {
			return conn, nil
		}
		return nil, ErrSSLNotSupported
	}

	tlsCfg := cloneTLSConfig(cfg)
	switch mode {
	case SSLPrefer, SSLRequire:
		// Match PostgreSQL prefer/require semantics unless the caller explicitly
		// supplied verification settings in cfg.
		if !hasCallerVerification(tlsCfg) {
			tlsCfg.InsecureSkipVerify = true
		}
	case SSLVerifyCA:
		roots := tlsCfg.RootCAs
		callerVerify := tlsCfg.VerifyConnection
		tlsCfg.InsecureSkipVerify = true
		tlsCfg.VerifyConnection = func(cs tls.ConnectionState) error {
			if err := verifyCACertChain(cs, roots); err != nil {
				return err
			}
			if callerVerify != nil {
				return callerVerify(cs)
			}
			return nil
		}
	case SSLVerifyFull:
		tlsCfg.InsecureSkipVerify = false
		if tlsCfg.ServerName == "" {
			return nil, errors.New("auth: verify-full requires ServerName in tls.Config")
		}
	}

	return handshakeTLS(ctx, conn, tlsCfg)
}

func handshakeTLS(ctx context.Context, conn net.Conn, cfg *tls.Config) (*tls.Conn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	tlsCfg := cloneTLSConfig(cfg)
	tlsConn := tls.Client(conn, tlsCfg)
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return nil, fmt.Errorf("auth: TLS handshake: %w", err)
	}
	return tlsConn, nil
}

func cloneTLSConfig(cfg *tls.Config) *tls.Config {
	var cloned *tls.Config
	if cfg == nil {
		cloned = &tls.Config{}
	} else {
		cloned = cfg.Clone()
	}
	if cloned.MinVersion == 0 {
		cloned.MinVersion = tls.VersionTLS12
	}
	return cloned
}

func hasCallerVerification(cfg *tls.Config) bool {
	return cfg.RootCAs != nil ||
		cfg.ServerName != "" ||
		cfg.VerifyConnection != nil ||
		cfg.VerifyPeerCertificate != nil
}

func verifyCACertChain(cs tls.ConnectionState, roots *x509.CertPool) error {
	if len(cs.PeerCertificates) == 0 {
		return errors.New("auth: server presented no TLS certificates")
	}
	intermediates := x509.NewCertPool()
	for _, cert := range cs.PeerCertificates[1:] {
		intermediates.AddCert(cert)
	}
	opts := x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
	}
	if _, err := cs.PeerCertificates[0].Verify(opts); err != nil {
		return err
	}
	return nil
}

func writeFull(w io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := w.Write(data)
		if err != nil {
			return err
		}
		if n <= 0 {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	return nil
}
