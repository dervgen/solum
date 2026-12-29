// Package shutdown provides graceful shutdown orchestration for services,
// collecting cleanup functions and executing them on OS signal.
package shutdown

import (
	"context"
	"errors"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"
)

type cleanupEntry struct {
	fn   func(context.Context) error
	name string
}

// Manager collects named cleanup functions and executes them during shutdown.
type Manager struct {
	exitFunc func(int)
	cleanups []cleanupEntry
	mu       sync.Mutex
}

// NewManager creates a new shutdown Manager.
func NewManager() *Manager {
	return &Manager{
		exitFunc: os.Exit,
	}
}

// SetExitFunc overrides the exit function invoked when a second force-exit signal
// arrives during ListenAndShutdownWithForce (defaults to os.Exit).
func (m *Manager) SetExitFunc(fn func(int)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if fn == nil {
		m.exitFunc = os.Exit
		return
	}
	m.exitFunc = fn
}

func (m *Manager) forceExit() {
	m.mu.Lock()
	fn := m.exitFunc
	m.mu.Unlock()
	if fn == nil {
		fn = os.Exit
	}
	fn(1)
}

// Add registers a named cleanup function. Cleanups are executed in reverse
// order during shutdown (LIFO).
func (m *Manager) Add(name string, fn func(context.Context) error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.cleanups = append(m.cleanups, cleanupEntry{name: name, fn: fn})
}

// Wait blocks until one of the specified signals is received, then returns
// a context for cleanup. If no signals are specified, defaults to SIGINT and SIGTERM.
func (m *Manager) Wait(signals ...os.Signal) context.Context {
	if len(signals) == 0 {
		signals = []os.Signal{os.Interrupt, syscall.SIGTERM}
	}

	quit := make(chan os.Signal, 1)
	signal.Notify(quit, signals...)
	<-quit
	signal.Stop(quit)

	return context.Background()
}

// WaitContext blocks until one of the specified signals is received and returns
// a context that is canceled when the signal arrives. This is the preferred
// way to integrate with context-aware servers (e.g., http.Server.Shutdown).
//
// If no signals are specified, defaults to SIGINT and SIGTERM.
// The returned cancel function MUST be called to release resources.
func (m *Manager) WaitContext(ctx context.Context, signals ...os.Signal) (context.Context, context.CancelFunc) {
	if len(signals) == 0 {
		signals = []os.Signal{os.Interrupt, syscall.SIGTERM}
	}

	return signal.NotifyContext(ctx, signals...)
}

// Shutdown runs all registered cleanup functions in reverse order (LIFO),
// passing the provided context for timeout control. Returns a combined
// error of all failed cleanups.
//
// Individual cleanup panics are recovered and do not prevent subsequent
// cleanups from running.
func (m *Manager) Shutdown(ctx context.Context) error {
	m.mu.Lock()
	cleanups := make([]cleanupEntry, len(m.cleanups))
	copy(cleanups, m.cleanups)
	m.mu.Unlock()

	var errs []error
	// Execute in reverse order.
	for i := len(cleanups) - 1; i >= 0; i-- {
		entry := cleanups[i]
		if err := m.runCleanup(ctx, entry); err != nil {
			errs = append(errs, err)
		}
	}

	return errors.Join(errs...)
}

// runCleanup executes a single cleanup function with panic isolation.
func (m *Manager) runCleanup(ctx context.Context, entry cleanupEntry) (retErr error) {
	defer func() {
		if r := recover(); r != nil {
			retErr = &CleanupPanicError{Name: entry.name, Value: r}
		}
	}()
	return entry.fn(ctx)
}

// CleanupPanicError wraps a panic that occurred during a cleanup function.
type CleanupPanicError struct {
	Value any
	Name  string
}

func (e *CleanupPanicError) Error() string {
	return "shutdown: cleanup " + e.Name + " panicked"
}

// ListenAndShutdown is a convenience function that blocks until a signal is
// received, then runs all cleanup functions with the given timeout.
func (m *Manager) ListenAndShutdown(timeout time.Duration, signals ...os.Signal) error {
	m.Wait(signals...)

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	return m.Shutdown(ctx)
}

// ListenAndShutdownWithForce blocks until a signal is received, then runs
// all cleanup functions with the given timeout. If a second signal is
// received during cleanup, the process exits immediately with code 1.
func (m *Manager) ListenAndShutdownWithForce(timeout time.Duration, signals ...os.Signal) error {
	if len(signals) == 0 {
		signals = []os.Signal{os.Interrupt, syscall.SIGTERM}
	}

	quit := make(chan os.Signal, 1)
	signal.Notify(quit, signals...)
	<-quit

	// Re-register to catch second signal for force exit.
	done := make(chan struct{})
	var forceWG sync.WaitGroup
	forceWG.Add(1)
	go func() {
		defer forceWG.Done()
		select {
		case <-quit:
			signal.Stop(quit)
			m.forceExit()
		case <-done:
		}
	}()
	defer func() {
		signal.Stop(quit)
		close(done)
		forceWG.Wait()
	}()

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	return m.Shutdown(ctx)
}
