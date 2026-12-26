// Package env provides ephemeral port reservation, process-group-isolated
// subprocess supervision, failure log dumping, and backoff-based readiness
// polling for backend integration tests.
package env

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"sync"
	"testing"
	"time"

	"github.com/dervgen/solum/core/backoff"
	"github.com/dervgen/solum/sandbox/procgroup"
)

const (
	defaultReadinessTimeout = 15 * time.Second
	defaultWaitDelay        = 5 * time.Second
	defaultLogBufferLimit   = 1 << 20 // 1 MiB per process
)

// ReservePort binds an ephemeral loopback TCP port, closes the listener,
// and returns the assigned port number.
func ReservePort(tb testing.TB) int {
	tb.Helper()
	ports := ReservePorts(tb, 1)
	return ports[0]
}

// ReservePorts reserves n distinct loopback TCP ports simultaneously before
// closing the listeners so ports do not collide within the same call.
func ReservePorts(tb testing.TB, n int) []int {
	tb.Helper()
	if n <= 0 {
		return nil
	}
	listeners := make([]net.Listener, 0, n)
	ports := make([]int, 0, n)
	defer func() {
		for _, ln := range listeners {
			closeQuiet(ln)
		}
	}()
	for range n {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			tb.Fatalf("env.ReservePorts: listen loopback: %v", err)
		}
		listeners = append(listeners, ln)
		tcpAddr, ok := ln.Addr().(*net.TCPAddr)
		if !ok {
			tb.Fatalf("env.ReservePorts: unexpected addr type %T", ln.Addr())
		}
		ports = append(ports, tcpAddr.Port)
	}
	return ports
}

// ProcessSpec configures a managed subprocess launched by StartProcess.
type ProcessSpec struct {
	ReadyCheck   func(ctx context.Context) error
	Name         string
	Command      string
	Dir          string
	ReadyURL     string
	Args         []string
	Env          []string
	ReadyTimeout time.Duration
	WaitDelay    time.Duration
	MaxLogBytes  int
}

// ManagedProcess wraps a running child process isolated in its own process group.
type ManagedProcess struct {
	cmd       *exec.Cmd
	cancel    context.CancelFunc
	logs      *boundedBuffer
	doneCh    chan struct{}
	exitErr   error
	name      string
	waitDelay time.Duration
	stopOnce  sync.Once
	mu        sync.Mutex
}

type boundedBuffer struct {
	buf       bytes.Buffer
	limit     int
	truncated bool
	mu        sync.Mutex
}

func newBoundedBuffer(limit int) *boundedBuffer {
	if limit <= 0 {
		limit = defaultLogBufferLimit
	}
	return &boundedBuffer{limit: limit}
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	n := len(p)
	if b.buf.Len()+n <= b.limit {
		_, _ = b.buf.Write(p)
		return n, nil
	}
	b.truncated = true
	if n >= b.limit {
		b.buf.Reset()
		_, _ = b.buf.Write(p[n-b.limit:])
		return n, nil
	}
	drop := b.buf.Len() + n - b.limit
	b.buf.Next(drop)
	_, _ = b.buf.Write(p)
	return n, nil
}

func (b *boundedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.truncated {
		return "[...log truncated...]\n" + b.buf.String()
	}
	return b.buf.String()
}

// StartProcess launches spec as a process-group-isolated subprocess, registers
// automatic teardown and failure log dumping via tb.Cleanup, and waits for
// readiness if ReadyURL or ReadyCheck is configured.
func StartProcess(tb testing.TB, spec ProcessSpec) *ManagedProcess {
	tb.Helper()
	if spec.Command == "" {
		tb.Fatalf("env.StartProcess: Command must not be empty")
	}
	name := spec.Name
	if name == "" {
		name = spec.Command
	}
	waitDelay := spec.WaitDelay
	if waitDelay <= 0 {
		waitDelay = defaultWaitDelay
	}
	readyTimeout := spec.ReadyTimeout
	if readyTimeout <= 0 {
		readyTimeout = defaultReadinessTimeout
	}

	ctx, cancel := context.WithCancel(context.Background())
	// #nosec G204 -- test harness intentionally executes caller-provided test binary.
	cmd := exec.CommandContext(ctx, spec.Command, spec.Args...)
	cmd.Dir = spec.Dir
	if len(spec.Env) > 0 {
		cmd.Env = append(os.Environ(), spec.Env...)
	}
	logs := newBoundedBuffer(spec.MaxLogBytes)
	cmd.Stdout = logs
	cmd.Stderr = logs
	procgroup.ConfigureCancellation(cmd, waitDelay)

	if err := cmd.Start(); err != nil {
		cancel()
		tb.Fatalf("env.StartProcess(%s): start failed: %v", name, err)
	}

	mp := &ManagedProcess{
		cmd:       cmd,
		cancel:    cancel,
		logs:      logs,
		doneCh:    make(chan struct{}),
		name:      name,
		waitDelay: waitDelay,
	}
	go func() {
		err := cmd.Wait()
		mp.mu.Lock()
		mp.exitErr = err
		mp.mu.Unlock()
		close(mp.doneCh)
	}()

	tb.Cleanup(func() {
		mp.Stop()
		if tb.Failed() {
			if out := mp.Logs(); out != "" {
				tb.Logf("=== subprocess logs (%s) ===\n%s", mp.name, out)
			}
		}
	})

	readyCtx, readyCancel := context.WithTimeout(context.Background(), readyTimeout)
	defer readyCancel()

	if spec.ReadyCheck != nil {
		if err := mp.waitReady(readyCtx, spec.ReadyCheck); err != nil {
			mp.Stop()
			tb.Fatalf("env.StartProcess(%s): ready check failed: %v\nlogs:\n%s", name, err, mp.Logs())
		}
	} else if spec.ReadyURL != "" {
		check := func(c context.Context) error {
			return checkHTTPReadyOnce(c, spec.ReadyURL)
		}
		if err := mp.waitReady(readyCtx, check); err != nil {
			mp.Stop()
			tb.Fatalf("env.StartProcess(%s): HTTP readiness %s failed: %v\nlogs:\n%s", name, spec.ReadyURL, err, mp.Logs())
		}
	}

	return mp
}

func (p *ManagedProcess) waitReady(ctx context.Context, fn func(context.Context) error) error {
	bo := backoff.New(backoff.Config{
		Initial: 25 * time.Millisecond,
		Max:     250 * time.Millisecond,
		Factor:  1.5,
		Jitter:  0.1,
	})
	var lastErr error
	for {
		select {
		case <-p.doneCh:
			p.mu.Lock()
			exitErr := p.exitErr
			p.mu.Unlock()
			return fmt.Errorf("process exited prematurely (%w); last probe error: %w", exitErr, lastErr)
		default:
		}
		err := fn(ctx)
		if err == nil {
			return nil
		}
		lastErr = err
		if waitErr := backoff.Wait(ctx, bo.Next()); waitErr != nil {
			return fmt.Errorf("timed out waiting for readiness: %w (last error: %w)", waitErr, lastErr)
		}
	}
}

// PID returns the OS process ID of the managed process, or 0 if not started.
func (p *ManagedProcess) PID() int {
	if p == nil || p.cmd == nil || p.cmd.Process == nil {
		return 0
	}
	return p.cmd.Process.Pid
}

// Logs returns the captured combined stdout/stderr output of the process.
func (p *ManagedProcess) Logs() string {
	if p == nil || p.logs == nil {
		return ""
	}
	return p.logs.String()
}

// Done returns a channel closed once the managed process has exited.
func (p *ManagedProcess) Done() <-chan struct{} {
	return p.doneCh
}

// Stop terminates the process group and waits up to WaitDelay for exit.
func (p *ManagedProcess) Stop() {
	if p == nil {
		return
	}
	p.stopOnce.Do(func() {
		p.cancel()
		timer := time.NewTimer(p.waitDelay)
		defer timer.Stop()
		select {
		case <-p.doneCh:
		case <-timer.C:
			procgroup.KillProcessGroup(p.cmd)
			<-p.doneCh
		}
	})
}

// WaitHTTPReady polls targetURL with exponential backoff until it returns HTTP 2xx
// or ctx expires.
func WaitHTTPReady(ctx context.Context, targetURL string) error {
	return WaitFunc(ctx, func(c context.Context) error {
		return checkHTTPReadyOnce(c, targetURL)
	})
}

func checkHTTPReadyOnce(ctx context.Context, targetURL string) error {
	reqCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, targetURL, http.NoBody)
	if err != nil {
		return err
	}
	client := &http.Client{Timeout: 2 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("http %s returned status %d", targetURL, resp.StatusCode)
	}
	return nil
}

// WaitTCPReady polls a TCP address until a connection succeeds or ctx expires.
func WaitTCPReady(ctx context.Context, addr string) error {
	dialer := &net.Dialer{Timeout: time.Second}
	return WaitFunc(ctx, func(c context.Context) error {
		conn, err := dialer.DialContext(c, "tcp", addr)
		if err != nil {
			return err
		}
		closeQuiet(conn)
		return nil
	})
}

func closeQuiet(c io.Closer) {
	if c != nil {
		_ = c.Close()
	}
}

// WaitFunc invokes fn with bounded exponential backoff until fn returns nil or ctx expires.
func WaitFunc(ctx context.Context, fn func(context.Context) error) error {
	if fn == nil {
		return errors.New("env.WaitFunc: nil probe function")
	}
	bo := backoff.New(backoff.Config{
		Initial: 25 * time.Millisecond,
		Max:     250 * time.Millisecond,
		Factor:  1.5,
		Jitter:  0.1,
	})
	var lastErr error
	for {
		err := fn(ctx)
		if err == nil {
			return nil
		}
		lastErr = err
		if waitErr := backoff.Wait(ctx, bo.Next()); waitErr != nil {
			return fmt.Errorf("wait condition unmet: %w (last error: %w)", waitErr, lastErr)
		}
	}
}
