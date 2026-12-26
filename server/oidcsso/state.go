package oidcsso

import (
	"context"
	"fmt"
	"sync"
	"time"
)

const defaultStateMaxSize = 16384

// AuthState stores ephemeral PKCE and redirect bindings keyed by OAuth state.
type AuthState struct {
	ExpiresAt     time.Time `json:"expires_at"`
	CodeVerifier  string    `json:"code_verifier"`
	Nonce         string    `json:"nonce"`
	RedirectAfter string    `json:"redirect_after"`
}

// StateStore atomically saves and single-use consumes OAuth authorization state.
// Distributed deployments can use github.com/dervgen/solum/redis/oidcstate.RedisStateStore.
type StateStore interface {
	Save(ctx context.Context, state string, record AuthState, ttl time.Duration) error
	Consume(ctx context.Context, state string) (*AuthState, error)
}

// SessionKVStore abstracts an external key-value store (such as *solum/redis.Client)
// for server-side BFF session storage so browser cookies remain compact.
type SessionKVStore interface {
	Set(ctx context.Context, key string, value any, expiration time.Duration) error
	Get(ctx context.Context, key string) (string, error)
	Del(ctx context.Context, keys ...string) error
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
