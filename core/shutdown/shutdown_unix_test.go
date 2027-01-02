//go:build unix

package shutdown

import (
	"context"
	"os"
	"syscall"
	"testing"
	"time"
)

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
