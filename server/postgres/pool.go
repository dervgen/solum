// Package postgres provides PostgreSQL connection pooling and a simple
// file-based migration runner built on pgx.
package postgres

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// Config holds the configuration for a PostgreSQL connection pool.
type Config struct {
	// DSN is the PostgreSQL connection string (e.g. "postgres://user:pass@host:5432/db").
	DSN string

	// MaxConns is the maximum number of connections in the pool. Defaults to 10.
	MaxConns int32

	// MinConns is the minimum number of idle connections kept open. Defaults to 2.
	MinConns int32

	// MaxConnLifetime is the maximum lifetime of a connection. Defaults to 1 hour.
	MaxConnLifetime time.Duration

	// MaxConnIdleTime is the maximum idle time before a connection is closed. Defaults to 30 minutes.
	MaxConnIdleTime time.Duration
}

// NewPool creates a new pgxpool.Pool with the provided configuration.
func NewPool(ctx context.Context, cfg Config) (*pgxpool.Pool, error) {
	if cfg.MaxConns <= 0 {
		cfg.MaxConns = 10
	}
	if cfg.MinConns <= 0 {
		cfg.MinConns = 2
	}
	if cfg.MaxConnLifetime <= 0 {
		cfg.MaxConnLifetime = time.Hour
	}
	if cfg.MaxConnIdleTime <= 0 {
		cfg.MaxConnIdleTime = 30 * time.Minute
	}

	poolCfg, err := pgxpool.ParseConfig(cfg.DSN)
	if err != nil {
		return nil, err
	}

	poolCfg.MaxConns = cfg.MaxConns
	poolCfg.MinConns = cfg.MinConns
	poolCfg.MaxConnLifetime = cfg.MaxConnLifetime
	poolCfg.MaxConnIdleTime = cfg.MaxConnIdleTime

	pool, err := pgxpool.NewWithConfig(ctx, poolCfg)
	if err != nil {
		return nil, err
	}

	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, err
	}

	return pool, nil
}

// HealthCheck pings the PostgreSQL database through the pool to verify connectivity.
func HealthCheck(ctx context.Context, pool *pgxpool.Pool) error {
	return pool.Ping(ctx)
}
