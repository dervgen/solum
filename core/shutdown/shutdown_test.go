package shutdown

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sync"
	"syscall"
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

func TestManagerDefaultSIGTERM(t *testing.T) {
	m := NewManager()
	cleaned := make(chan struct{})
	m.Add("sigterm-hook", func(_ context.Context) error {
		close(cleaned)
		return nil
	})

	done := make(chan error, 1)
	go func() {
		done <- m.ListenAndShutdown(time.Second)
	}()

	time.Sleep(30 * time.Millisecond)
	p, err := os.FindProcess(os.Getpid())
	if err != nil {
		t.Fatalf("FindProcess: %v", err)
	}
	if err := p.Signal(syscall.SIGTERM); err != nil {
		t.Fatalf("Signal(SIGTERM): %v", err)
	}

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("ListenAndShutdown error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("ListenAndShutdown did not react to SIGTERM by default")
	}

	select {
	case <-cleaned:
	default:
		t.Fatal("expected cleanup hook to have run")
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

func TestWaitContext(t *testing.T) {
	m := NewManager()

	parentCtx := context.Background()
	ctx, cancel := m.WaitContext(parentCtx, syscall.SIGUSR1)
	defer cancel()

	// Send SIGUSR1 to self.
	go func() {
		time.Sleep(30 * time.Millisecond)
		p, err := os.FindProcess(os.Getpid())
		if err != nil {
			return
		}
		_ = p.Signal(syscall.SIGUSR1)
	}()

	select {
	case <-ctx.Done():
		// Expected — context canceled by signal.
	case <-time.After(2 * time.Second):
		t.Fatal("WaitContext did not cancel on SIGUSR1")
	}
}

func TestListenAndShutdownWithForce(t *testing.T) {
	m := NewManager()
	cleaned := make(chan struct{})
	m.Add("hook", func(_ context.Context) error {
		close(cleaned)
		return nil
	})

	done := make(chan error, 1)
	go func() {
		done <- m.ListenAndShutdownWithForce(time.Second, syscall.SIGUSR2)
	}()

	time.Sleep(30 * time.Millisecond)
	p, err := os.FindProcess(os.Getpid())
	if err != nil {
		t.Fatalf("FindProcess: %v", err)
	}
	if err := p.Signal(syscall.SIGUSR2); err != nil {
		t.Fatalf("Signal(SIGUSR2): %v", err)
	}

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("ListenAndShutdownWithForce error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("ListenAndShutdownWithForce did not react")
	}

	select {
	case <-cleaned:
	default:
		t.Fatal("expected cleanup hook to have run")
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

func TestListenAndShutdownWithForce_SecondSignalCallsExitFunc(t *testing.T) {
	m := NewManager()
	exitCh := make(chan int, 1)
	m.SetExitFunc(func(code int) {
		exitCh <- code
	})

	inCleanup := make(chan struct{})
	releaseCleanup := make(chan struct{})
	m.Add("blocking-hook", func(_ context.Context) error {
		close(inCleanup)
		<-releaseCleanup
		return nil
	})

	done := make(chan error, 1)
	go func() {
		done <- m.ListenAndShutdownWithForce(2*time.Second, syscall.SIGUSR2)
	}()

	time.Sleep(30 * time.Millisecond)
	p, err := os.FindProcess(os.Getpid())
	if err != nil {
		t.Fatalf("FindProcess: %v", err)
	}
	if err := p.Signal(syscall.SIGUSR2); err != nil {
		t.Fatalf("first Signal(SIGUSR2): %v", err)
	}

	select {
	case <-inCleanup:
	case <-time.After(2 * time.Second):
		t.Fatal("cleanup did not start after first SIGUSR2")
	}

	if err := p.Signal(syscall.SIGUSR2); err != nil {
		t.Fatalf("second Signal(SIGUSR2): %v", err)
	}

	select {
	case code := <-exitCh:
		if code != 1 {
			t.Fatalf("expected force exit code 1, got %d", code)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("expected injected exitFunc to be called on second SIGUSR2")
	}

	close(releaseCleanup)
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("ListenAndShutdownWithForce returned unexpected error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("ListenAndShutdownWithForce did not finish after releasing cleanup")
	}
}
