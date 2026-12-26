//go:build e2e

package redis

import (
	"context"
	"testing"
	"time"
)

const (
	e2eRedisAddr = "localhost:6379"
	e2eRedisDB   = 15
)

func newE2EClient(t *testing.T) *Client {
	t.Helper()
	c, err := New(Config{
		Addr: e2eRedisAddr,
		DB:   e2eRedisDB,
	})
	if err != nil {
		t.Fatalf("failed to connect to Redis: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func TestE2E_Redis_SetGetDel(t *testing.T) {
	c := newE2EClient(t)
	ctx := context.Background()
	key := "e2e:test:setgetdel"
	t.Cleanup(func() { _ = c.Del(ctx, key) })

	// Set
	if err := c.Set(ctx, key, "hello", time.Minute); err != nil {
		t.Fatalf("Set failed: %v", err)
	}

	// Get
	val, err := c.Get(ctx, key)
	if err != nil {
		t.Fatalf("Get failed: %v", err)
	}
	if val != "hello" {
		t.Fatalf("expected 'hello', got %q", val)
	}

	// Del
	if err := c.Del(ctx, key); err != nil {
		t.Fatalf("Del failed: %v", err)
	}

	// Get after Del should fail
	_, err = c.Get(ctx, key)
	if err == nil {
		t.Fatal("expected error after Del")
	}
}

func TestE2E_Redis_Ping(t *testing.T) {
	c := newE2EClient(t)
	if err := c.Ping(context.Background()); err != nil {
		t.Fatalf("Ping failed: %v", err)
	}
}

func TestE2E_Redis_Lock(t *testing.T) {
	c := newE2EClient(t)
	ctx := context.Background()
	key := "e2e:test:lock"
	t.Cleanup(func() { _ = c.Del(ctx, key) })

	// Acquire
	lock, err := c.Acquire(ctx, key, 5*time.Second)
	if err != nil {
		t.Fatalf("Acquire failed: %v", err)
	}

	// Cannot re-acquire
	_, err = c.Acquire(ctx, key, 5*time.Second)
	if err != ErrLockNotAcquired {
		t.Fatalf("expected ErrLockNotAcquired, got: %v", err)
	}

	// Release
	if err := lock.Release(ctx); err != nil {
		t.Fatalf("Release failed: %v", err)
	}

	// Can acquire again after release
	lock2, err := c.Acquire(ctx, key, 5*time.Second)
	if err != nil {
		t.Fatalf("re-Acquire failed: %v", err)
	}
	_ = lock2.Release(ctx)
}

func TestE2E_Redis_LockExtend(t *testing.T) {
	c := newE2EClient(t)
	ctx := context.Background()
	key := "e2e:test:lock:extend"
	t.Cleanup(func() { _ = c.Del(ctx, key) })

	lock, err := c.Acquire(ctx, key, 2*time.Second)
	if err != nil {
		t.Fatalf("Acquire failed: %v", err)
	}

	// Extend TTL
	if err := lock.Extend(ctx, 10*time.Second); err != nil {
		t.Fatalf("Extend failed: %v", err)
	}

	// Verify still held — cannot re-acquire
	_, err = c.Acquire(ctx, key, 5*time.Second)
	if err != ErrLockNotAcquired {
		t.Fatalf("expected lock still held after Extend, got: %v", err)
	}

	_ = lock.Release(ctx)
}

func TestE2E_Redis_Cache_SetGet(t *testing.T) {
	c := newE2EClient(t)
	ctx := context.Background()
	cache := NewCache(c)
	key := "e2e:test:cache:setget"
	t.Cleanup(func() { _ = c.Del(ctx, key) })

	type item struct {
		Name  string `json:"name"`
		Count int    `json:"count"`
	}

	// Set
	if err := cache.Set(ctx, key, item{Name: "widget", Count: 42}, time.Minute); err != nil {
		t.Fatalf("Cache.Set failed: %v", err)
	}

	// Get
	result, err := Get[item](ctx, cache, key)
	if err != nil {
		t.Fatalf("Cache.Get failed: %v", err)
	}
	if result.Name != "widget" || result.Count != 42 {
		t.Fatalf("expected {widget, 42}, got {%s, %d}", result.Name, result.Count)
	}
}

func TestE2E_Redis_Cache_GetOrSet(t *testing.T) {
	c := newE2EClient(t)
	ctx := context.Background()
	cache := NewCache(c)
	key := "e2e:test:cache:getorset"
	t.Cleanup(func() { _ = c.Del(ctx, key) })

	callCount := 0
	factory := func() (string, error) {
		callCount++
		return "computed-value", nil
	}

	// First call — factory executes
	val, err := GetOrSet(ctx, cache, key, time.Minute, factory)
	if err != nil {
		t.Fatalf("GetOrSet failed: %v", err)
	}
	if val != "computed-value" {
		t.Fatalf("expected 'computed-value', got %q", val)
	}
	if callCount != 1 {
		t.Fatalf("expected factory called once, got %d", callCount)
	}

	// Second call — cached, factory not called
	val, err = GetOrSet(ctx, cache, key, time.Minute, factory)
	if err != nil {
		t.Fatalf("GetOrSet (cached) failed: %v", err)
	}
	if val != "computed-value" {
		t.Fatalf("expected 'computed-value' from cache, got %q", val)
	}
	if callCount != 1 {
		t.Fatalf("expected factory still called once, got %d", callCount)
	}
}

func TestE2E_Redis_Cache_Delete(t *testing.T) {
	c := newE2EClient(t)
	ctx := context.Background()
	cache := NewCache(c)
	key := "e2e:test:cache:delete"
	t.Cleanup(func() { _ = c.Del(ctx, key) })

	if err := cache.Set(ctx, key, "to-delete", time.Minute); err != nil {
		t.Fatalf("Set failed: %v", err)
	}

	if err := cache.Delete(ctx, key); err != nil {
		t.Fatalf("Delete failed: %v", err)
	}

	_, err := Get[string](ctx, cache, key)
	if err != ErrCacheMiss {
		t.Fatalf("expected ErrCacheMiss after delete, got: %v", err)
	}
}
