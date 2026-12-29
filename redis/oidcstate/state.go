// Package oidcstate provides a Redis-backed distributed single-use OAuth state store
// implementing github.com/dervgen/solum/core/authcontract.StateStore via atomic GETDEL.
package oidcstate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/dervgen/solum/core/authcontract"
	solumredis "github.com/dervgen/solum/redis"
	goredis "github.com/redis/go-redis/v9"
)

const defaultRedisStatePrefix = "oidcsso:state:"

// RedisStateStore implements distributed single-use OAuth state storage backed by Redis GETDEL.
type RedisStateStore struct {
	client *solumredis.Client
	prefix string
}

// NewRedisStateStore constructs a Redis-backed single-use state store.
func NewRedisStateStore(client *solumredis.Client) *RedisStateStore {
	return &RedisStateStore{
		client: client,
		prefix: defaultRedisStatePrefix,
	}
}

// Save serializes and writes state to Redis with the configured TTL.
func (s *RedisStateStore) Save(ctx context.Context, state string, record authcontract.AuthState, ttl time.Duration) error {
	if s.client == nil || state == "" {
		return authcontract.ErrInvalidState
	}
	if record.ExpiresAt.IsZero() {
		record.ExpiresAt = time.Now().UTC().Add(ttl)
	}
	raw, err := json.Marshal(record)
	if err != nil {
		return fmt.Errorf("marshal oauth state: %w", err)
	}
	if err := s.client.Set(ctx, s.prefix+state, raw, ttl); err != nil {
		return fmt.Errorf("store oauth state in redis: %w", err)
	}
	return nil
}

// Consume atomically retrieves and deletes state via Redis GETDEL.
func (s *RedisStateStore) Consume(ctx context.Context, state string) (*authcontract.AuthState, error) {
	if s.client == nil || state == "" {
		return nil, authcontract.ErrInvalidState
	}
	raw, err := s.client.Underlying().GetDel(ctx, s.prefix+state).Result()
	if errors.Is(err, goredis.Nil) {
		return nil, authcontract.ErrInvalidState
	}
	if err != nil {
		return nil, fmt.Errorf("consume oauth state in redis: %w", err)
	}
	var rec authcontract.AuthState
	if err := json.Unmarshal([]byte(raw), &rec); err != nil {
		return nil, authcontract.ErrInvalidState
	}
	if !time.Now().UTC().Before(rec.ExpiresAt) {
		return nil, authcontract.ErrInvalidState
	}
	return &rec, nil
}
