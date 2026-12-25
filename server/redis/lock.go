package redis

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"time"

	goredis "github.com/redis/go-redis/v9"
)

// ErrLockNotAcquired is returned when a lock cannot be obtained.
var ErrLockNotAcquired = errors.New("redis: lock not acquired")

// ErrLockNotHeld is returned when attempting to release or extend a lock
// that is not held by this owner.
var ErrLockNotHeld = errors.New("redis: lock not held")

// ErrInvalidTTL is returned when Acquire or Extend receives a non-positive TTL.
var ErrInvalidTTL = errors.New("redis: lock TTL must be positive")

// Lock represents a distributed lock backed by Redis using SET NX EX.
type Lock struct {
	client *Client
	key    string
	value  string
}

// Acquire attempts to obtain a distributed lock on the given key with the
// specified TTL. The lock is associated with a random value so that only the
// holder can release or extend it.
func (c *Client) Acquire(ctx context.Context, key string, ttl time.Duration) (*Lock, error) {
	if ttl <= 0 {
		return nil, ErrInvalidTTL
	}
	value, err := randomValue()
	if err != nil {
		return nil, err
	}

	ok, err := c.rdb.SetNX(ctx, key, value, ttl).Result()
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, ErrLockNotAcquired
	}

	return &Lock{
		client: c,
		key:    key,
		value:  value,
	}, nil
}

// Release removes the lock, but only if the caller still holds it.
// Uses a Lua script to ensure atomicity.
func (l *Lock) Release(ctx context.Context) error {
	const script = `
		if redis.call("GET", KEYS[1]) == ARGV[1] then
			return redis.call("DEL", KEYS[1])
		else
			return 0
		end
	`
	result, err := l.client.rdb.Eval(ctx, script, []string{l.key}, l.value).Int64()
	if err != nil {
		if errors.Is(err, goredis.Nil) {
			return ErrLockNotHeld
		}
		return err
	}
	if result == 0 {
		return ErrLockNotHeld
	}
	return nil
}

// Extend extends the TTL of the lock, but only if the caller still holds it.
// Uses a Lua script to ensure atomicity.
func (l *Lock) Extend(ctx context.Context, ttl time.Duration) error {
	if ttl <= 0 {
		return ErrInvalidTTL
	}
	const script = `
		if redis.call("GET", KEYS[1]) == ARGV[1] then
			return redis.call("PEXPIRE", KEYS[1], ARGV[2])
		else
			return 0
		end
	`
	ms := max(ttl.Milliseconds(), 1)
	result, err := l.client.rdb.Eval(ctx, script, []string{l.key}, l.value, ms).Int64()
	if err != nil {
		if errors.Is(err, goredis.Nil) {
			return ErrLockNotHeld
		}
		return err
	}
	if result == 0 {
		return ErrLockNotHeld
	}
	return nil
}

// randomValue generates a random hex string for lock ownership.
func randomValue() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
