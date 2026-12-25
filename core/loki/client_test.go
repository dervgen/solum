package loki

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestNewDefaults(t *testing.T) {
	c, err := New(Config{})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })

	if c.cfg.Endpoint != "http://localhost:3100" {
		t.Fatalf("expected default endpoint, got %q", c.cfg.Endpoint)
	}
	if c.cfg.BatchSize != 100 {
		t.Fatalf("expected default batch size 100, got %d", c.cfg.BatchSize)
	}
	if c.cfg.FlushInterval != time.Second {
		t.Fatalf("expected default flush interval 1s, got %v", c.cfg.FlushInterval)
	}
}

func TestPushAddsToBuffer(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	c, err := New(Config{
		Endpoint:      srv.URL,
		BatchSize:     1000, // large batch to prevent auto-flush
		FlushInterval: time.Hour,
	})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })

	ctx := context.Background()
	if err := c.Push(ctx, map[string]string{"app": "test"}, "line1"); err != nil {
		t.Fatalf("Push failed: %v", err)
	}

	c.mu.Lock()
	total := c.batchLen()
	c.mu.Unlock()

	if total != 1 {
		t.Fatalf("expected 1 entry in batch, got %d", total)
	}
}

func TestPushMergesLabels(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var req pushRequest
		if err := json.Unmarshal(body, &req); err != nil {
			t.Errorf("unmarshal error: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if len(req.Streams) != 1 {
			t.Errorf("expected 1 stream, got %d", len(req.Streams))
		}
		s := req.Streams[0]
		if s.Stream["env"] != "prod" {
			t.Errorf("expected default label env=prod, got %q", s.Stream["env"])
		}
		if s.Stream["app"] != "myapp" {
			t.Errorf("expected push label app=myapp, got %q", s.Stream["app"])
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	c, err := New(Config{
		Endpoint:      srv.URL,
		Labels:        map[string]string{"env": "prod"},
		BatchSize:     1000,
		FlushInterval: time.Hour,
	})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })

	ctx := context.Background()
	_ = c.Push(ctx, map[string]string{"app": "myapp"}, "test line")
	if err := c.Flush(ctx); err != nil {
		t.Fatalf("Flush failed: %v", err)
	}
}

func TestPushLabelsOverrideDefaults(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var req pushRequest
		_ = json.Unmarshal(body, &req)
		if len(req.Streams) > 0 && req.Streams[0].Stream["env"] != "staging" {
			t.Errorf("expected per-push label to override default, got %q", req.Streams[0].Stream["env"])
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	c, err := New(Config{
		Endpoint:      srv.URL,
		Labels:        map[string]string{"env": "prod"},
		BatchSize:     1000,
		FlushInterval: time.Hour,
	})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })

	ctx := context.Background()
	_ = c.Push(ctx, map[string]string{"env": "staging"}, "override test")
	_ = c.Flush(ctx)
}

func TestFlushEmpty(t *testing.T) {
	c, err := New(Config{
		Endpoint:      "http://should-not-be-called",
		FlushInterval: time.Hour,
	})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })

	// Flushing with no entries should be a no-op and not make HTTP requests.
	if err := c.Flush(context.Background()); err != nil {
		t.Fatalf("Flush on empty batch should succeed, got: %v", err)
	}
}

func TestFlushSendsToLoki(t *testing.T) {
	var received pushRequest
	var headers http.Header

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		headers = r.Header.Clone()
		body, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(body, &received)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	c, err := New(Config{
		Endpoint:      srv.URL,
		TenantID:      "tenant-1",
		BatchSize:     1000,
		FlushInterval: time.Hour,
	})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })

	ctx := context.Background()
	_ = c.Push(ctx, map[string]string{"job": "test"}, "hello loki")
	_ = c.Push(ctx, map[string]string{"job": "test"}, "hello again")

	if err := c.Flush(ctx); err != nil {
		t.Fatalf("Flush failed: %v", err)
	}

	// Verify JSON structure.
	if len(received.Streams) != 1 {
		t.Fatalf("expected 1 stream, got %d", len(received.Streams))
	}
	if len(received.Streams[0].Values) != 2 {
		t.Fatalf("expected 2 values, got %d", len(received.Streams[0].Values))
	}
	if received.Streams[0].Values[0][1] != "hello loki" {
		t.Fatalf("unexpected line: %s", received.Streams[0].Values[0][1])
	}

	// Verify headers.
	if ct := headers.Get("Content-Type"); ct != "application/json" {
		t.Fatalf("expected Content-Type application/json, got %q", ct)
	}
	if tid := headers.Get("X-Scope-OrgID"); tid != "tenant-1" {
		t.Fatalf("expected X-Scope-OrgID tenant-1, got %q", tid)
	}
}

func TestFlushMultipleStreams(t *testing.T) {
	var received pushRequest

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(body, &received)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	c, err := New(Config{
		Endpoint:      srv.URL,
		BatchSize:     1000,
		FlushInterval: time.Hour,
	})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })

	ctx := context.Background()
	_ = c.Push(ctx, map[string]string{"job": "a"}, "stream-a")
	_ = c.Push(ctx, map[string]string{"job": "b"}, "stream-b")

	if err := c.Flush(ctx); err != nil {
		t.Fatalf("Flush failed: %v", err)
	}

	if len(received.Streams) != 2 {
		t.Fatalf("expected 2 streams, got %d", len(received.Streams))
	}
}

func TestBatchSizeTriggersFlush(t *testing.T) {
	var flushCount atomic.Int32
	flushed := make(chan struct{}, 1)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		flushCount.Add(1)
		w.WriteHeader(http.StatusNoContent)
		select {
		case flushed <- struct{}{}:
		default:
		}
	}))
	defer srv.Close()

	c, err := New(Config{
		Endpoint:      srv.URL,
		BatchSize:     3,
		FlushInterval: time.Hour,
	})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })

	ctx := context.Background()
	for i := 0; i < 3; i++ {
		_ = c.Push(ctx, map[string]string{"app": "test"}, "line")
	}

	select {
	case <-flushed:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for auto-flush when batch size reached")
	}

	if flushCount.Load() < 1 {
		t.Fatal("expected at least one auto-flush when batch size reached")
	}
}

func TestClose(t *testing.T) {
	var flushed atomic.Bool

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		flushed.Store(true)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	c, err := New(Config{
		Endpoint:      srv.URL,
		BatchSize:     1000,
		FlushInterval: time.Hour,
	})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}

	ctx := context.Background()
	_ = c.Push(ctx, map[string]string{"app": "test"}, "before-close")

	if err := c.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}

	if !flushed.Load() {
		t.Fatal("expected Close to flush remaining entries")
	}
}

func TestLabelsKey(t *testing.T) {
	labels1 := map[string]string{"a": "1", "b": "2"}
	labels2 := map[string]string{"b": "2", "a": "1"}
	labels3 := map[string]string{"a": "1", "c": "3"}

	key1 := labelsKey(labels1)
	key2 := labelsKey(labels2)
	key3 := labelsKey(labels3)

	if key1 != key2 {
		t.Fatalf("expected same key for same labels, got %q and %q", key1, key2)
	}
	if key1 == key3 {
		t.Fatal("expected different keys for different labels")
	}
}

func TestOnErrorCallback(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("server error"))
	}))
	defer srv.Close()

	errCh := make(chan string, 1)

	c, err := New(Config{
		Endpoint:      srv.URL,
		BatchSize:     1000,
		FlushInterval: 20 * time.Millisecond,
		OnError: func(err error) {
			select {
			case errCh <- err.Error():
			default:
			}
		},
	})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })

	ctx := context.Background()
	_ = c.Push(ctx, map[string]string{"app": "test"}, "error-test")

	var errMsg string
	select {
	case errMsg = <-errCh:
	case <-time.After(2 * time.Second):
		t.Fatal("expected OnError callback to be invoked")
	}
	if errMsg == "" {
		t.Fatal("expected non-empty error message in OnError callback")
	}
	if !strings.Contains(errMsg, "500") {
		t.Fatalf("expected error to contain status 500, got: %s", errMsg)
	}
}

func TestConcurrentPush(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	c, err := New(Config{
		Endpoint:      srv.URL,
		BatchSize:     1000,
		FlushInterval: time.Hour,
	})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })

	ctx := context.Background()
	var wg sync.WaitGroup
	const goroutines = 50
	const pushesPerGoroutine = 20

	for i := 0; i < goroutines; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < pushesPerGoroutine; j++ {
				_ = c.Push(ctx, map[string]string{"goroutine": "test"}, "concurrent line")
			}
		}()
	}

	wg.Wait()

	// Verify batch count.
	c.mu.Lock()
	total := c.batchLen()
	c.mu.Unlock()

	// Some entries may have been auto-flushed, so we just verify no panic/race occurred.
	// With -race flag, this test validates there are no data races.
	t.Logf("batch contains %d entries after concurrent pushes", total)
}

func TestPushNonBlockingAndCloseIdempotent(t *testing.T) {
	srvEntered := make(chan struct{})
	releaseSrv := make(chan struct{})
	slowDone := make(chan struct{})
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(releaseSrv) }) }
	defer release()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		select {
		case <-srvEntered:
		default:
			close(srvEntered)
		}
		<-releaseSrv
		w.WriteHeader(http.StatusNoContent)
		select {
		case <-slowDone:
		default:
			close(slowDone)
		}
	}))
	defer srv.Close()

	c, err := New(Config{
		Endpoint:         srv.URL,
		BatchSize:        2,
		MaxBufferEntries: 3,
		FlushInterval:    time.Hour,
	})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}

	// Both Push calls must return immediately while releaseSrv is still blocking the HTTP handler.
	for i := range 2 {
		if pushErr := c.Push(context.Background(), map[string]string{"app": "async"}, "line-"+string(rune('a'+i))); pushErr != nil {
			t.Fatalf("Push %d failed: %v", i, pushErr)
		}
	}

	// Confirm the asynchronous background flush reached the blocked server after Push returned.
	select {
	case <-srvEntered:
	case <-time.After(2 * time.Second):
		t.Fatal("background flush did not reach server asynchronously")
	}

	release()

	select {
	case <-slowDone:
	case <-time.After(2 * time.Second):
		t.Fatal("background flush did not complete asynchronously")
	}

	if err := c.Close(); err != nil {
		t.Fatalf("first Close failed: %v", err)
	}
	if err := c.Close(); err != nil {
		t.Fatalf("second Close failed: %v", err)
	}
	if err := c.Push(context.Background(), map[string]string{"app": "async"}, "after-close"); err == nil {
		t.Fatal("expected Push after Close to fail")
	}
}

func TestPushBufferCap(t *testing.T) {
	c, err := New(Config{
		Endpoint:         "http://127.0.0.1:1",
		BatchSize:        100,
		MaxBufferEntries: 2,
		FlushInterval:    time.Hour,
	})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })

	ctx := context.Background()
	if err := c.Push(ctx, nil, "l1"); err != nil {
		t.Fatalf("Push 1 failed: %v", err)
	}
	if err := c.Push(ctx, nil, "l2"); err != nil {
		t.Fatalf("Push 2 failed: %v", err)
	}
	if err := c.Push(ctx, nil, "l3"); !errors.Is(err, ErrBufferFull) {
		t.Fatalf("Push 3 err = %v, want ErrBufferFull", err)
	}
}

func TestCloseDoesNotDropInFlightBatch(t *testing.T) {
	inFlightStarted := make(chan struct{})
	releaseFlush := make(chan struct{})
	var pushedLines []string
	var mu sync.Mutex

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-inFlightStarted:
		default:
			close(inFlightStarted)
			<-releaseFlush
		}
		body, _ := io.ReadAll(r.Body)
		var req pushRequest
		if err := json.Unmarshal(body, &req); err == nil {
			mu.Lock()
			for _, st := range req.Streams {
				for _, val := range st.Values {
					pushedLines = append(pushedLines, val[1])
				}
			}
			mu.Unlock()
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	c, err := New(Config{
		Endpoint:      srv.URL,
		BatchSize:     1,
		FlushInterval: time.Hour,
	})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}

	if err := c.Push(context.Background(), map[string]string{"app": "loki"}, "in-flight-line"); err != nil {
		t.Fatalf("Push 1 failed: %v", err)
	}
	<-inFlightStarted

	// Close stops backgroundFlush without canceling in-flight HTTP flush inside closeFlushTimeout.
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(releaseFlush) }) }
	defer release()

	closeDone := make(chan error, 1)
	go func() {
		closeDone <- c.Close()
	}()
	select {
	case <-c.stopCh:
	case <-time.After(2 * time.Second):
		t.Fatal("Close did not signal stopCh")
	}
	select {
	case closeErr := <-closeDone:
		t.Fatalf("Close returned before in-flight flush completed: %v", closeErr)
	default:
	}
	release()

	if closeErr := <-closeDone; closeErr != nil {
		t.Fatalf("Close failed: %v", closeErr)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(pushedLines) != 1 || pushedLines[0] != "in-flight-line" {
		t.Fatalf("expected in-flight batch delivered intact, got %v", pushedLines)
	}
}
