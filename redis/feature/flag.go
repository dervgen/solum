// Package feature provides feature flag management with in-memory and
// Redis-backed stores, percentage-based rollout, and standard net/http middleware.
package feature

import (
	"context"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"net/http"
	"sync"

	solumerrors "github.com/dervgen/solum/core/errors"
	"github.com/redis/go-redis/v9"
)

// Flag represents a feature flag configuration.
type Flag struct {
	Name       string `json:"name"`
	Enabled    bool   `json:"enabled"`
	Percentage int    `json:"percentage"`
}

// Store reads feature flags.
type Store interface {
	Get(ctx context.Context, name string) (Flag, error)
	List(ctx context.Context) ([]Flag, error)
}

// MemoryStore is an in-memory Store.
type MemoryStore struct {
	flags map[string]Flag
	mu    sync.RWMutex
}

// NewMemoryStore creates a new MemoryStore.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{flags: make(map[string]Flag)}
}

// Set adds or updates a feature flag.
func (s *MemoryStore) Set(name string, f Flag) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f.Name = name
	s.flags[name] = f
}

// Get retrieves a flag by name.
func (s *MemoryStore) Get(_ context.Context, name string) (Flag, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	f, ok := s.flags[name]
	if !ok {
		return Flag{}, fmt.Errorf("feature: flag %q not found", name)
	}
	return f, nil
}

// List returns all stored flags.
func (s *MemoryStore) List(_ context.Context) ([]Flag, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	result := make([]Flag, 0, len(s.flags))
	for _, f := range s.flags {
		result = append(result, f)
	}
	return result, nil
}

// RedisStore is a Redis hash-backed Store.
type RedisStore struct {
	rdb     *redis.Client
	hashKey string
}

// NewRedisStore creates a RedisStore using rdb and hashKey.
func NewRedisStore(rdb *redis.Client, hashKey string) *RedisStore {
	if hashKey == "" {
		hashKey = "feature_flags"
	}
	return &RedisStore{rdb: rdb, hashKey: hashKey}
}

// Set stores a flag in Redis.
func (s *RedisStore) Set(ctx context.Context, name string, f Flag) error {
	f.Name = name
	data, err := json.Marshal(f)
	if err != nil {
		return err
	}
	return s.rdb.HSet(ctx, s.hashKey, name, string(data)).Err()
}

// Get retrieves a flag from Redis.
func (s *RedisStore) Get(ctx context.Context, name string) (Flag, error) {
	data, err := s.rdb.HGet(ctx, s.hashKey, name).Result()
	if err != nil {
		return Flag{}, fmt.Errorf("feature: flag %q not found: %w", name, err)
	}
	var f Flag
	if err := json.Unmarshal([]byte(data), &f); err != nil {
		return Flag{}, err
	}
	return f, nil
}

// List returns all flags from Redis.
func (s *RedisStore) List(ctx context.Context) ([]Flag, error) {
	raw, err := s.rdb.HGetAll(ctx, s.hashKey).Result()
	if err != nil {
		return nil, fmt.Errorf("feature: list flags: %w", err)
	}
	result := make([]Flag, 0, len(raw))
	for _, v := range raw {
		var f Flag
		if err := json.Unmarshal([]byte(v), &f); err != nil {
			return nil, err
		}
		result = append(result, f)
	}
	return result, nil
}

// Evaluator evaluates feature flags including deterministic percentage rollouts.
type Evaluator struct {
	store Store
}

// NewEvaluator creates an Evaluator backed by store.
func NewEvaluator(store Store) *Evaluator {
	return &Evaluator{store: store}
}

// IsEnabled reports whether flagName is enabled for userID.
func (e *Evaluator) IsEnabled(ctx context.Context, flagName, userID string) bool {
	f, err := e.store.Get(ctx, flagName)
	if err != nil || !f.Enabled {
		return false
	}
	if f.Percentage >= 100 {
		return true
	}
	if f.Percentage <= 0 {
		return false
	}
	h := fnv.New32a()
	_, _ = h.Write([]byte(flagName + ":" + userID))
	return int(h.Sum32()%100) < f.Percentage
}

// RequireFlagHTTP returns a standard net/http middleware gating next behind flagName.
func RequireFlagHTTP(eval *Evaluator, flagName string, userIDFn func(*http.Request) string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		uid := ""
		if userIDFn != nil {
			uid = userIDFn(r)
		}
		if eval == nil || !eval.IsEnabled(r.Context(), flagName, uid) {
			solumerrors.WriteCodeHTTP(w, http.StatusNotFound, solumerrors.ECFeatureDisabled,
				fmt.Sprintf("feature %q is disabled", flagName), nil, "")
			return
		}
		if next != nil {
			next.ServeHTTP(w, r)
		}
	})
}
