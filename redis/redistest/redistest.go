// Package redistest provides per-test Redis key-prefix namespace isolation
// with automatic SCAN+DEL cleanup on test completion.
package redistest

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	goredis "github.com/redis/go-redis/v9"
)

// Namespace isolates Redis keys under a unique random prefix and cleans up all
// matching keys via tb.Cleanup.
type Namespace struct {
	client *goredis.Client
	prefix string
}

// NewNamespace creates a unique key prefix (`<base>:<hex>:`) and registers
// automatic key cleanup via tb.Cleanup.
func NewNamespace(tb testing.TB, client *goredis.Client, base string) *Namespace {
	tb.Helper()
	if base == "" {
		base = "it"
	}
	var b [6]byte
	if _, err := rand.Read(b[:]); err != nil {
		tb.Fatalf("redistest.NewNamespace: random bytes: %v", err)
	}
	ns := &Namespace{
		client: client,
		prefix: strings.TrimSuffix(base, ":") + ":" + hex.EncodeToString(b[:]) + ":",
	}
	if client != nil {
		tb.Cleanup(func() {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if err := ns.Purge(ctx); err != nil {
				tb.Logf("redistest cleanup purge(%s) failed: %v", ns.prefix, err)
			}
		})
	}
	return ns
}

// Prefix returns the isolated namespace prefix.
func (n *Namespace) Prefix() string {
	return n.prefix
}

// Key qualifies name with the namespace prefix.
func (n *Namespace) Key(name string) string {
	return n.prefix + strings.TrimPrefix(name, ":")
}

// Purge scans and deletes all keys matching Prefix()+"*".
func (n *Namespace) Purge(ctx context.Context) error {
	if n == nil || n.client == nil {
		return nil
	}
	var cursor uint64
	pattern := n.prefix + "*"
	for {
		keys, next, err := n.client.Scan(ctx, cursor, pattern, 200).Result()
		if err != nil {
			return err
		}
		if len(keys) > 0 {
			if err := n.client.Del(ctx, keys...).Err(); err != nil {
				return err
			}
		}
		cursor = next
		if cursor == 0 {
			return nil
		}
	}
}
