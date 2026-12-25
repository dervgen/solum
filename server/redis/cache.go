package redis

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	goredis "github.com/redis/go-redis/v9"
)

// ErrCacheMiss is returned when a key is not found in the cache.
var ErrCacheMiss = errors.New("redis: cache miss")

// Cache wraps a Client with JSON marshal/unmarshal for typed caching.
type Cache struct {
	client *Client
}

// NewCache creates a new Cache backed by the given Client.
func NewCache(client *Client) *Cache {
	return &Cache{client: client}
}

// Get retrieves the cached value for key and JSON-decodes it into type T.
func Get[T any](ctx context.Context, c *Cache, key string) (T, error) {
	var zero T
	data, err := c.client.Get(ctx, key)
	if err != nil {
		if errors.Is(err, goredis.Nil) {
			return zero, ErrCacheMiss
		}
		return zero, err
	}

	var result T
	if err := json.Unmarshal([]byte(data), &result); err != nil {
		return zero, err
	}
	return result, nil
}

// Set JSON-encodes the value and stores it with the given TTL.
func (c *Cache) Set(ctx context.Context, key string, value any, ttl time.Duration) error {
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	return c.client.Set(ctx, key, string(data), ttl)
}

// Delete removes a key from the cache.
func (c *Cache) Delete(ctx context.Context, key string) error {
	return c.client.Del(ctx, key)
}

// GetOrSet implements the cache-aside pattern: it first attempts to read
// from cache, and on a miss calls fn to compute the value, caches it,
// and returns it.
func GetOrSet[T any](ctx context.Context, c *Cache, key string, ttl time.Duration, fn func() (T, error)) (T, error) {
	result, err := Get[T](ctx, c, key)
	if err == nil {
		return result, nil
	}
	if !errors.Is(err, ErrCacheMiss) {
		var zero T
		return zero, err
	}

	result, err = fn()
	if err != nil {
		var zero T
		return zero, err
	}

	if setErr := c.Set(ctx, key, result, ttl); setErr != nil {
		var zero T
		return zero, setErr
	}
	return result, nil
}
