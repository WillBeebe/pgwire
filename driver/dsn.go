package driver

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/WillBeebe/pgwire/auth"
)

const (
	defaultHost = "localhost"
	defaultPort = "5432"
	defaultUser = "postgres"
)

// ErrInvalidDSN indicates a malformed PostgreSQL connection string or option.
var ErrInvalidDSN = errors.New("pgwire: invalid DSN")

// Config holds parsed PostgreSQL connection settings.
type Config struct {
	Host           string
	HostAddr       string
	Port           string
	User           string
	Password       string
	Database       string
	SSLMode        auth.SSLMode
	SSLRootCert    string
	SSLCert        string
	SSLKey         string
	SSLServerName  string
	ConnectTimeout time.Duration
	TLSConfig      *tls.Config
	StartupParams  map[string]string
}

// Clone returns a deep copy of Config safe for independent modification.
func (c *Config) Clone() *Config {
	if c == nil {
		return nil
	}
	cp := *c
	if c.TLSConfig != nil {
		cp.TLSConfig = c.TLSConfig.Clone()
	}
	if len(c.StartupParams) > 0 {
		cp.StartupParams = make(map[string]string, len(c.StartupParams))
		for k, v := range c.StartupParams {
			cp.StartupParams[k] = v
		}
	}
	return &cp
}

// ParseDSN parses either a PostgreSQL URI (postgres:// or postgresql://) or a
// libpq-style keyword=value connection string into a Config.
func ParseDSN(dsn string) (*Config, error) {
	cfg := &Config{
		Host:          defaultHost,
		Port:          defaultPort,
		User:          defaultUser,
		SSLMode:       auth.SSLPrefer,
		StartupParams: make(map[string]string),
	}

	trimmed := strings.Trim(dsn, " \t\n\r\v\f")
	if trimmed == "" {
		return cfg, nil
	}

	if hasURLScheme(trimmed) {
		if err := parseURLDSN(trimmed, cfg); err != nil {
			return nil, err
		}
	} else {
		if err := parseKeyValueDSN(trimmed, cfg); err != nil {
			return nil, err
		}
	}

	if err := validateConfig(cfg); err != nil {
		return nil, err
	}
	return cfg, nil
}

func hasURLScheme(s string) bool {
	lower := strings.ToLower(s)
	return strings.HasPrefix(lower, "postgres://") || strings.HasPrefix(lower, "postgresql://")
}

func parseURLDSN(dsn string, cfg *Config) error {
	u, err := url.Parse(dsn)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidDSN, err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "postgres" && scheme != "postgresql" {
		return fmt.Errorf("%w: unsupported scheme %q", ErrInvalidDSN, u.Scheme)
	}

	if u.User != nil {
		cfg.User = u.User.Username()
		if pw, ok := u.User.Password(); ok {
			cfg.Password = pw
		}
	}

	if u.Host != "" {
		host := u.Hostname()
		port := u.Port()
		if host != "" {
			cfg.Host = host
		}
		if port != "" {
			cfg.Port = port
		}
	}

	if db := strings.TrimPrefix(u.Path, "/"); db != "" {
		cfg.Database = db
	}

	q := u.Query()
	for k, vals := range q {
		if len(vals) == 0 {
			continue
		}
		// Use the last specified value when a query key repeats, matching URL semantics.
		if err := applyOption(cfg, k, vals[len(vals)-1]); err != nil {
			return err
		}
	}
	return nil
}

func isASCIIWhitespace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\n' || b == '\r' || b == '\v' || b == '\f'
}

func parseKeyValueDSN(dsn string, cfg *Config) error {
	i := 0
	n := len(dsn)
	for i < n {
		for i < n && isASCIIWhitespace(dsn[i]) {
			i++
		}
		if i >= n {
			break
		}

		keyStart := i
		for i < n && dsn[i] != '=' && !isASCIIWhitespace(dsn[i]) {
			i++
		}
		key := dsn[keyStart:i]
		if key == "" {
			return fmt.Errorf("%w: empty keyword near offset %d", ErrInvalidDSN, i)
		}

		for i < n && isASCIIWhitespace(dsn[i]) {
			i++
		}
		if i >= n || dsn[i] != '=' {
			return fmt.Errorf("%w: missing '=' after keyword %q", ErrInvalidDSN, key)
		}
		i++ // consume '='

		for i < n && isASCIIWhitespace(dsn[i]) {
			i++
		}

		val, nextIdx, err := parseKeyValueToken(dsn, i, key)
		if err != nil {
			return err
		}
		i = nextIdx

		if err := applyOption(cfg, key, val); err != nil {
			return err
		}
	}
	return nil
}

func parseKeyValueToken(dsn string, start int, key string) (string, int, error) {
	n := len(dsn)
	if start >= n {
		return "", start, nil
	}

	if dsn[start] == '\'' {
		i := start + 1
		var b strings.Builder
		closed := false
		for i < n {
			ch := dsn[i]
			if ch == '\\' {
				if i+1 >= n {
					return "", 0, fmt.Errorf("%w: trailing backslash in value for %q", ErrInvalidDSN, key)
				}
				b.WriteByte(dsn[i+1])
				i += 2
				continue
			}
			if ch == '\'' {
				i++
				closed = true
				break
			}
			b.WriteByte(ch)
			i++
		}
		if !closed {
			return "", 0, fmt.Errorf("%w: unterminated quoted value for %q", ErrInvalidDSN, key)
		}
		return b.String(), i, nil
	}

	i := start
	var b strings.Builder
	for i < n && !isASCIIWhitespace(dsn[i]) {
		if dsn[i] == '\\' {
			if i+1 >= n {
				return "", 0, fmt.Errorf("%w: trailing backslash in value for %q", ErrInvalidDSN, key)
			}
			b.WriteByte(dsn[i+1])
			i += 2
			continue
		}
		b.WriteByte(dsn[i])
		i++
	}
	return b.String(), i, nil
}

func applyOption(cfg *Config, key, val string) error {
	switch strings.ToLower(strings.TrimSpace(key)) {
	case "host":
		if val != "" {
			cfg.Host = val
		}
	case "hostaddr":
		cfg.HostAddr = val
	case "port":
		if val != "" {
			cfg.Port = val
		}
	case "user":
		cfg.User = val
	case "password":
		cfg.Password = val
	case "dbname", "database":
		cfg.Database = val
	case "sslmode":
		cfg.SSLMode = auth.SSLMode(strings.ToLower(strings.TrimSpace(val)))
	case "sslrootcert":
		cfg.SSLRootCert = val
	case "sslcert":
		cfg.SSLCert = val
	case "sslkey":
		cfg.SSLKey = val
	case "sslservername":
		cfg.SSLServerName = val
	case "connect_timeout":
		dur, err := parseConnectTimeout(val)
		if err != nil {
			return err
		}
		cfg.ConnectTimeout = dur
	default:
		if key == "" {
			return fmt.Errorf("%w: empty parameter key", ErrInvalidDSN)
		}
		if cfg.StartupParams == nil {
			cfg.StartupParams = make(map[string]string)
		}
		cfg.StartupParams[key] = val
	}
	return nil
}

func parseConnectTimeout(val string) (time.Duration, error) {
	trimmed := strings.TrimSpace(val)
	if trimmed == "" || trimmed == "0" {
		return 0, nil
	}
	if secs, err := strconv.Atoi(trimmed); err == nil {
		if secs < 0 {
			return 0, fmt.Errorf("%w: negative connect_timeout %q", ErrInvalidDSN, val)
		}
		return time.Duration(secs) * time.Second, nil
	}
	d, err := time.ParseDuration(trimmed)
	if err != nil || d < 0 {
		return 0, fmt.Errorf("%w: invalid connect_timeout %q", ErrInvalidDSN, val)
	}
	return d, nil
}

func validateConfig(cfg *Config) error {
	portNum, err := strconv.Atoi(cfg.Port)
	if err != nil || portNum < 1 || portNum > 65535 {
		return fmt.Errorf("%w: invalid port %q", ErrInvalidDSN, cfg.Port)
	}
	switch cfg.SSLMode {
	case "", auth.SSLDisable, auth.SSLAllow, auth.SSLPrefer, auth.SSLRequire, auth.SSLVerifyCA, auth.SSLVerifyFull:
	default:
		return fmt.Errorf("%w: %w: %q", ErrInvalidDSN, auth.ErrInvalidSSLMode, cfg.SSLMode)
	}
	if (cfg.SSLCert != "" && cfg.SSLKey == "") || (cfg.SSLCert == "" && cfg.SSLKey != "") {
		return fmt.Errorf("%w: sslcert and sslkey must both be specified", ErrInvalidDSN)
	}
	return nil
}

func buildTLSConfig(cfg *Config) (*tls.Config, error) {
	var tlsCfg *tls.Config
	if cfg.TLSConfig != nil {
		tlsCfg = cfg.TLSConfig.Clone()
	} else {
		tlsCfg = &tls.Config{}
	}

	if cfg.SSLRootCert != "" {
		pemData, err := os.ReadFile(cfg.SSLRootCert)
		if err != nil {
			return nil, fmt.Errorf("pgwire: read sslrootcert %q: %w", cfg.SSLRootCert, err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemData) {
			return nil, fmt.Errorf("%w: failed to parse PEM certificates in sslrootcert %q", ErrInvalidDSN, cfg.SSLRootCert)
		}
		tlsCfg.RootCAs = pool
	}

	if cfg.SSLCert != "" && cfg.SSLKey != "" {
		cert, err := tls.LoadX509KeyPair(cfg.SSLCert, cfg.SSLKey)
		if err != nil {
			return nil, fmt.Errorf("pgwire: load client cert/key: %w", err)
		}
		tlsCfg.Certificates = append(tlsCfg.Certificates, cert)
	}

	if tlsCfg.ServerName == "" && cfg.SSLServerName != "" {
		tlsCfg.ServerName = cfg.SSLServerName
	}

	// Only populate ServerName from Host automatically when verify-full requires it;
	// setting ServerName under prefer/require without a caller CA disables libpq-compatible
	// opportunistic encryption in auth.NegotiateTLS.
	if cfg.SSLMode == auth.SSLVerifyFull && tlsCfg.ServerName == "" && cfg.Host != "" && !isUnixSocketHost(cfg.Host) {
		tlsCfg.ServerName = cfg.Host
	}

	// Under prefer/require with RootCAs configured (via sslrootcert or WithTLSConfig)
	// and neither ServerName nor VerifyConnection set, auth.NegotiateTLS would see
	// hasCallerVerification==true and leave InsecureSkipVerify=false with ServerName=="",
	// failing crypto/tls. Verify the CA chain without hostname matching, matching
	// SSLVerifyCA and libpq semantics.
	if (cfg.SSLMode == "" || cfg.SSLMode == auth.SSLPrefer || cfg.SSLMode == auth.SSLRequire) &&
		tlsCfg.RootCAs != nil && tlsCfg.ServerName == "" && tlsCfg.VerifyConnection == nil {
		roots := tlsCfg.RootCAs
		tlsCfg.InsecureSkipVerify = true
		tlsCfg.VerifyConnection = func(cs tls.ConnectionState) error {
			return verifyCACertChain(cs, roots)
		}
	}

	return tlsCfg, nil
}

func verifyCACertChain(cs tls.ConnectionState, roots *x509.CertPool) error {
	if len(cs.PeerCertificates) == 0 {
		return errors.New("pgwire: server presented no TLS certificates")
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

func isUnixSocketHost(host string) bool {
	return strings.HasPrefix(host, "/") || strings.HasPrefix(host, "@")
}
