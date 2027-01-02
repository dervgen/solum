package shutdown

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

func TestManagerAddAndShutdown(t *testing.T) {
	m := NewManager()

	var mu sync.Mutex
	var order []string

	m.Add("first", func(_ context.Context) error {
		mu.Lock()
		order = append(order, "first")
		mu.Unlock()
		return nil
	})
	m.Add("second", func(_ context.Context) error {
		mu.Lock()
		order = append(order, "second")
		mu.Unlock()
		return nil
	})
	m.Add("third", func(_ context.Context) error {
		mu.Lock()
		order = append(order, "third")
		mu.Unlock()
		return nil
	})

	err := m.Shutdown(context.Background())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// Verify LIFO order.
	expected := []string{"third", "second", "first"}
	if len(order) != len(expected) {
		t.Fatalf("expected %d cleanups, got %d", len(expected), len(order))
	}
	for i, v := range expected {
		if order[i] != v {
			t.Fatalf("expected order[%d]=%q, got %q", i, v, order[i])
		}
	}
}

func TestManagerShutdownTimeout(t *testing.T) {
	m := NewManager()

	m.Add("slow", func(ctx context.Context) error {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(5 * time.Second):
			return nil
		}
	})

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	err := m.Shutdown(ctx)
	if err == nil {
		t.Fatal("expected timeout error")
	}
}

func TestManagerShutdownError(t *testing.T) {
	m := NewManager()

	m.Add("ok", func(_ context.Context) error {
		return nil
	})
	m.Add("fail", func(_ context.Context) error {
		return fmt.Errorf("cleanup failed")
	})
	m.Add("ok2", func(_ context.Context) error {
		return nil
	})

	err := m.Shutdown(context.Background())
	if err == nil {
		t.Fatal("expected error from failed cleanup")
	}
	if err.Error() != "cleanup failed" {
		t.Fatalf("unexpected error message: %v", err)
	}
}

func TestManagerEmpty(t *testing.T) {
	m := NewManager()
	err := m.Shutdown(context.Background())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestManagerShutdownPanicIsolation(t *testing.T) {
	m := NewManager()

	var mu sync.Mutex
	var ran []string

	m.Add("first", func(_ context.Context) error {
		mu.Lock()
		ran = append(ran, "first")
		mu.Unlock()
		return nil
	})
	m.Add("panicker", func(_ context.Context) error {
		panic("boom")
	})
	m.Add("third", func(_ context.Context) error {
		mu.Lock()
		ran = append(ran, "third")
		mu.Unlock()
		return nil
	})

	err := m.Shutdown(context.Background())
	if err == nil {
		t.Fatal("expected error from panic")
	}

	// Verify that cleanups on both sides of the panicker ran (LIFO: third, panicker, first).
	if len(ran) != 2 {
		t.Fatalf("expected 2 cleanups to run around the panic, got %d: %v", len(ran), ran)
	}
	if ran[0] != "third" || ran[1] != "first" {
		t.Fatalf("expected [third, first], got %v", ran)
	}

	// Verify error is a CleanupPanicError.
	var panicErr *CleanupPanicError
	if !errors.As(err, &panicErr) {
		t.Fatalf("expected CleanupPanicError, got %T: %v", err, err)
	}
	if panicErr.Name != "panicker" {
		t.Fatalf("expected panic from 'panicker', got %q", panicErr.Name)
	}
}

func TestShutdown_Timeout_Synctest(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m := NewManager()
		m.Add("slow-hook", func(ctx context.Context) error {
			<-ctx.Done()
			return ctx.Err()
		})

		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		defer cancel()

		done := make(chan error, 1)
		go func() {
			done <- m.Shutdown(ctx)
		}()

		time.Sleep(60 * time.Millisecond)
		synctest.Wait()

		err := <-done
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("expected context.DeadlineExceeded, got %v", err)
		}
	})
}
