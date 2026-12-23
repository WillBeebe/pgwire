package driver

import (
	"context"
	"crypto/tls"
	"database/sql"
	"database/sql/driver"
	"time"
)

// DriverName is the name registered with database/sql.
const DriverName = "pgwire"

func init() {
	sql.Register(DriverName, &Driver{})
}

var (
	_ driver.Driver        = (*Driver)(nil)
	_ driver.DriverContext = (*Driver)(nil)
	_ driver.Connector     = (*Connector)(nil)
)

// Driver implements database/sql/driver.Driver and driver.DriverContext.
type Driver struct{}

// Open parses dsn and opens a new PostgreSQL wire v3 connection.
func (d *Driver) Open(dsn string) (driver.Conn, error) {
	c, err := d.OpenConnector(dsn)
	if err != nil {
		return nil, err
	}
	return c.Connect(context.Background())
}

// OpenConnector parses dsn and returns a reusable driver.Connector.
func (d *Driver) OpenConnector(dsn string) (driver.Connector, error) {
	return NewConnector(dsn)
}

// Option customizes a Connector created via NewConnector.
type Option func(*Config)

// WithTLSConfig sets a custom *tls.Config cloned per connection attempt.
func WithTLSConfig(cfg *tls.Config) Option {
	return func(c *Config) {
		if cfg != nil {
			c.TLSConfig = cfg.Clone()
		}
	}
}

// WithConnectTimeout overrides the connection dial and startup timeout.
func WithConnectTimeout(d time.Duration) Option {
	return func(c *Config) {
		c.ConnectTimeout = d
	}
}

// Connector implements database/sql/driver.Connector for pgwire.
type Connector struct {
	cfg *Config
	drv *Driver
}

// NewConnector constructs a Connector from a DSN and optional overrides.
func NewConnector(dsn string, opts ...Option) (*Connector, error) {
	cfg, err := ParseDSN(dsn)
	if err != nil {
		return nil, err
	}
	for _, opt := range opts {
		if opt != nil {
			opt(cfg)
		}
	}
	if err := validateConfig(cfg); err != nil {
		return nil, err
	}
	return &Connector{
		cfg: cfg,
		drv: &Driver{},
	}, nil
}

// Connect establishes a new authenticated PostgreSQL connection.
// Per database/sql/driver.Connector, Connect never returns driver.ErrBadConn.
func (c *Connector) Connect(ctx context.Context) (driver.Conn, error) {
	return dialAndConnect(ctx, c.cfg.Clone())
}

// Driver returns the parent Driver instance.
func (c *Connector) Driver() driver.Driver {
	if c.drv == nil {
		return &Driver{}
	}
	return c.drv
}
