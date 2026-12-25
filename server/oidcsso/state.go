package oidcsso

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	goredis "github.com/redis/go-redis/v9"

	cbredis "github.com/dervgen/solum/server/redis"
)

const (
	redisStatePrefix    = "oidcsso:state:"
	defaultStateMaxSize = 16384
)

// AuthState stores ephemeral PKCE and redirect bindings keyed by OAuth state.
type AuthState struct {
	ExpiresAt     time.Time `json:"expires_at"`
	CodeVerifier  string    `json:"code_verifier"`
	Nonce         string    `json:"nonce"`
	RedirectAfter string    `json:"redirect_after"`
}

// StateStore atomically saves and single-use consumes OAuth authorization state.
type StateStore interface {
	Save(ctx context.Context, state string, record AuthState, ttl time.Duration) error
	Consume(ctx context.Context, state string) (*AuthState, error)
}

// MemoryStateStore implements single-use OAuth state storage without background goroutines.
type MemoryStateStore struct {
	items map[string]AuthState
	mu    sync.Mutex
}

// NewMemoryStateStore constructs an in-memory single-use state store.
func NewMemoryStateStore() *MemoryStateStore {
	return &MemoryStateStore{
		items: make(map[string]AuthState),
	}
}

// Save stores state with an expiration timestamp and prunes expired items lazily.
func (s *MemoryStateStore) Save(_ context.Context, state string, record AuthState, ttl time.Duration) error {
	if state == "" {
		return ErrInvalidState
	}
	now := time.Now().UTC()
	if record.ExpiresAt.IsZero() {
		record.ExpiresAt = now.Add(ttl)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.items) >= defaultStateMaxSize {
		for k, v := range s.items {
			if !now.Before(v.ExpiresAt) {
				delete(s.items, k)
			}
		}
		if len(s.items) >= defaultStateMaxSize {
			return fmt.Errorf("state store full (%d entries): %w", defaultStateMaxSize, ErrInvalidState)
		}
	}
	s.items[state] = record
	return nil
}

// Consume atomically removes and returns state if present and unexpired.
func (s *MemoryStateStore) Consume(_ context.Context, state string) (*AuthState, error) {
	if state == "" {
		return nil, ErrInvalidState
	}
	now := time.Now().UTC()
	s.mu.Lock()
	rec, ok := s.items[state]
	if ok {
		delete(s.items, state)
	}
	s.mu.Unlock()
	if !ok || !now.Before(rec.ExpiresAt) {
		return nil, ErrInvalidState
	}
	return &rec, nil
}

// RedisStateStore implements distributed single-use OAuth state storage backed by Redis GETDEL.
type RedisStateStore struct {
	client *cbredis.Client
	prefix string
}

// NewRedisStateStore constructs a Redis-backed single-use state store.
func NewRedisStateStore(client *cbredis.Client) *RedisStateStore {
	return &RedisStateStore{
		client: client,
		prefix: redisStatePrefix,
	}
}

// Save serializes and writes state to Redis with the configured TTL.
func (s *RedisStateStore) Save(ctx context.Context, state string, record AuthState, ttl time.Duration) error {
	if s.client == nil || state == "" {
		return ErrInvalidState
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
func (s *RedisStateStore) Consume(ctx context.Context, state string) (*AuthState, error) {
	if s.client == nil || state == "" {
		return nil, ErrInvalidState
	}
	raw, err := s.client.Underlying().GetDel(ctx, s.prefix+state).Result()
	if errors.Is(err, goredis.Nil) {
		return nil, ErrInvalidState
	}
	if err != nil {
		return nil, fmt.Errorf("consume oauth state in redis: %w", err)
	}
	var rec AuthState
	if err := json.Unmarshal([]byte(raw), &rec); err != nil {
		return nil, ErrInvalidState
	}
	if !time.Now().UTC().Before(rec.ExpiresAt) {
		return nil, ErrInvalidState
	}
	return &rec, nil
}
