// Package redis provides a production-ready Redis client wrapper with
// connection pooling, distributed locking, and typed caching.
package redis

import (
	"context"
	"errors"
	"time"

	"github.com/redis/go-redis/v9"
)

// Config holds the configuration for the Redis client.
type Config struct {
	// Addr is the Redis server address. Defaults to "localhost:6379".
	Addr string

	// Password is the Redis authentication password.
	Password string

	// DB is the Redis database index.
	DB int

	// PoolSize is the maximum number of connections in the pool. Defaults to 10.
	PoolSize int

	// MaxRetries is the number of retries on transient failures. Defaults to 3.
	MaxRetries int
}

// Client wraps the go-redis client with convenience methods.
type Client struct {
	rdb *redis.Client
}

// New creates a new Redis Client with the provided configuration.
func New(cfg Config) (*Client, error) {
	if cfg.Addr == "" {
		cfg.Addr = "localhost:6379"
	}
	if cfg.PoolSize <= 0 {
		cfg.PoolSize = 10
	}
	if cfg.MaxRetries <= 0 {
		cfg.MaxRetries = 3
	}

	rdb := redis.NewClient(&redis.Options{
		Addr:       cfg.Addr,
		Password:   cfg.Password,
		DB:         cfg.DB,
		PoolSize:   cfg.PoolSize,
		MaxRetries: cfg.MaxRetries,
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if err := rdb.Ping(ctx).Err(); err != nil {
		return nil, errors.Join(err, rdb.Close())
	}

	return &Client{rdb: rdb}, nil
}

// Get retrieves the string value for the given key.
func (c *Client) Get(ctx context.Context, key string) (string, error) {
	return c.rdb.Get(ctx, key).Result()
}

// Set stores a key-value pair with an optional TTL. Pass 0 for no expiration.
func (c *Client) Set(ctx context.Context, key string, value any, ttl time.Duration) error {
	return c.rdb.Set(ctx, key, value, ttl).Err()
}

// Del removes one or more keys.
func (c *Client) Del(ctx context.Context, keys ...string) error {
	return c.rdb.Del(ctx, keys...).Err()
}

// Ping checks the Redis connection health.
func (c *Client) Ping(ctx context.Context) error {
	return c.rdb.Ping(ctx).Err()
}

// Close closes the Redis connection.
func (c *Client) Close() error {
	return c.rdb.Close()
}

// Underlying returns the underlying go-redis client for advanced operations.
func (c *Client) Underlying() *redis.Client {
	return c.rdb
}
