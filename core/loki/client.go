// Package loki provides a client for pushing log entries to Grafana Loki
// via the HTTP push API with automatic batching and background flushing.
package loki

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	defaultMaxBufferEntries = 10000
	closeFlushTimeout       = 5 * time.Second
)

// ErrBufferFull indicates the Loki in-memory buffer has reached its configured limit.
var ErrBufferFull = errors.New("loki: log buffer full")

// Config holds the configuration for the Loki push client.
type Config struct {
	// Labels are default labels applied to every pushed log stream.
	Labels map[string]string

	// OnError is called when the background flush goroutine encounters an error.
	// If nil, errors are silently discarded.
	OnError func(error)

	// Endpoint is the base URL of the Loki instance.
	// Defaults to "http://localhost:3100".
	Endpoint string

	// TenantID is the X-Scope-OrgID header value for multi-tenant Loki.
	TenantID string

	// BatchSize is the maximum number of log entries to buffer before triggering
	// an asynchronous flush. Defaults to 100.
	BatchSize int

	// MaxBufferEntries bounds the in-memory batch size when Loki is unreachable.
	// Defaults to max(BatchSize*10, 10000).
	MaxBufferEntries int

	// FlushInterval is how often the background goroutine flushes buffered entries.
	// Defaults to 1 second.
	FlushInterval time.Duration
}

// Client is a batching Loki push client. It buffers log entries and flushes
// them asynchronously to the Loki push API either when the batch reaches BatchSize
// or on FlushInterval ticks.
type Client struct {
	http      *http.Client
	batch     map[string]*stream // keyed by sorted label string
	cancel    context.CancelFunc
	stopCh    chan struct{}
	done      chan struct{}
	flushCh   chan struct{}
	cfg       Config
	mu        sync.Mutex
	closed    atomic.Bool
	closeOnce sync.Once
}

// stream represents a Loki log stream for a specific label set.
type stream struct {
	labels map[string]string
	values []logEntry
}

// logEntry is a single Loki log entry: [timestamp_ns, line].
type logEntry struct {
	ts   time.Time
	line string
}

// pushRequest matches the Loki push API JSON schema.
type pushRequest struct {
	Streams []pushStream `json:"streams"`
}

type pushStream struct {
	Stream map[string]string `json:"stream"`
	Values [][]string        `json:"values"`
}

// New creates a new Loki Client with the provided configuration and starts
// a background flush goroutine.
func New(cfg Config) (*Client, error) {
	if cfg.Endpoint == "" {
		cfg.Endpoint = "http://localhost:3100"
	}
	if cfg.BatchSize <= 0 {
		cfg.BatchSize = 100
	}
	if cfg.FlushInterval <= 0 {
		cfg.FlushInterval = time.Second
	}
	if cfg.MaxBufferEntries <= 0 {
		cfg.MaxBufferEntries = max(cfg.BatchSize*10, defaultMaxBufferEntries)
	}
	if cfg.Labels == nil {
		cfg.Labels = make(map[string]string)
	}

	ctx, cancel := context.WithCancel(context.Background())

	c := &Client{
		cfg:     cfg,
		http:    &http.Client{Timeout: 10 * time.Second},
		batch:   make(map[string]*stream),
		cancel:  cancel,
		stopCh:  make(chan struct{}),
		done:    make(chan struct{}),
		flushCh: make(chan struct{}, 1),
	}

	go c.backgroundFlush(ctx)
	return c, nil
}

// Push adds a log line with the given labels to the internal buffer. Labels are
// merged with the default labels from the client configuration. When the buffer
// reaches BatchSize, an asynchronous background flush is triggered so callers are
// never blocked on remote HTTP I/O.
func (c *Client) Push(_ context.Context, labels map[string]string, line string) error {
	if c.closed.Load() {
		return errors.New("loki: client is closed")
	}

	merged := c.mergeLabels(labels)
	key := labelsKey(merged)

	c.mu.Lock()
	if c.closed.Load() {
		c.mu.Unlock()
		return errors.New("loki: client is closed")
	}
	if c.batchLen() >= c.cfg.MaxBufferEntries {
		c.mu.Unlock()
		select {
		case c.flushCh <- struct{}{}:
		default:
		}
		return ErrBufferFull
	}

	s, ok := c.batch[key]
	if !ok {
		s = &stream{labels: merged}
		c.batch[key] = s
	}
	s.values = append(s.values, logEntry{ts: time.Now(), line: line})

	totalEntries := c.batchLen()
	c.mu.Unlock()

	if totalEntries >= c.cfg.BatchSize {
		select {
		case c.flushCh <- struct{}{}:
		default:
		}
	}
	return nil
}

// Flush sends all buffered log entries to Loki.
func (c *Client) Flush(ctx context.Context) error {
	c.mu.Lock()
	if len(c.batch) == 0 {
		c.mu.Unlock()
		return nil
	}
	batch := c.batch
	c.batch = make(map[string]*stream)
	c.mu.Unlock()

	req := pushRequest{Streams: make([]pushStream, 0, len(batch))}
	for _, s := range batch {
		ps := pushStream{
			Stream: s.labels,
			Values: make([][]string, 0, len(s.values)),
		}
		for _, v := range s.values {
			ps.Values = append(ps.Values, []string{
				strconv.FormatInt(v.ts.UnixNano(), 10),
				v.line,
			})
		}
		req.Streams = append(req.Streams, ps)
	}

	body, err := json.Marshal(req)
	if err != nil {
		return fmt.Errorf("loki: marshal push request: %w", err)
	}

	url := c.cfg.Endpoint + "/loki/api/v1/push"
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("loki: create request: %w", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")
	if c.cfg.TenantID != "" {
		httpReq.Header.Set("X-Scope-OrgID", c.cfg.TenantID)
	}

	resp, err := c.http.Do(httpReq)
	if err != nil {
		c.requeueBatch(batch)
		return fmt.Errorf("loki: push: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode/100 != 2 {
		if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= http.StatusInternalServerError {
			c.requeueBatch(batch)
		}
		errBody, readErr := io.ReadAll(io.LimitReader(resp.Body, 512))
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		if readErr != nil && len(errBody) == 0 {
			return fmt.Errorf("loki: push returned status %d", resp.StatusCode)
		}
		return fmt.Errorf("loki: push returned status %d: %s", resp.StatusCode, string(errBody))
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	return nil
}

// requeueBatch restores a failed batch back into c.batch bounded by MaxBufferEntries
// so transient Loki outages (network errors, 429, 5xx) do not permanently drop logs.
func (c *Client) requeueBatch(failed map[string]*stream) {
	if c.closed.Load() || len(failed) == 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed.Load() {
		return
	}
	budget := c.cfg.MaxBufferEntries - c.batchLen()
	if budget <= 0 {
		return
	}
	for k, fs := range failed {
		if budget <= 0 {
			break
		}
		vals := fs.values
		if len(vals) > budget {
			// Retain the most recent entries within remaining buffer capacity.
			vals = vals[len(vals)-budget:]
		}
		if len(vals) == 0 {
			continue
		}
		if cur, ok := c.batch[k]; ok {
			merged := make([]logEntry, 0, len(vals)+len(cur.values))
			merged = append(merged, vals...)
			merged = append(merged, cur.values...)
			cur.values = merged
		} else {
			cp := make([]logEntry, len(vals))
			copy(cp, vals)
			c.batch[k] = &stream{labels: fs.labels, values: cp}
		}
		budget -= len(vals)
	}
}

// Close stops the background flush goroutine cleanly without preempting any
// in-flight HTTP push before closeFlushTimeout, then performs a final bounded flush
// of any remaining buffered entries. Close is safe to call multiple times.
func (c *Client) Close() error {
	var flushErr error
	c.closeOnce.Do(func() {
		c.closed.Store(true)
		close(c.stopCh)
		select {
		case <-c.done:
		case <-time.After(closeFlushTimeout):
			c.cancel()
			<-c.done
		}
		flushCtx, cancel := context.WithTimeout(context.Background(), closeFlushTimeout)
		defer cancel()
		flushErr = c.Flush(flushCtx)
	})
	return flushErr
}

// backgroundFlush flushes buffered entries periodically and when triggered by Push.
func (c *Client) backgroundFlush(ctx context.Context) {
	defer close(c.done)
	ticker := time.NewTicker(c.cfg.FlushInterval)
	defer ticker.Stop()

	flush := func() {
		if err := c.Flush(ctx); err != nil && c.cfg.OnError != nil {
			c.cfg.OnError(err)
		}
	}

	for {
		select {
		case <-c.stopCh:
			return
		case <-ctx.Done():
			return
		case <-ticker.C:
			flush()
		case <-c.flushCh:
			flush()
		}
	}
}

// batchLen returns the total number of log entries across all streams.
// Caller must hold c.mu.
func (c *Client) batchLen() int {
	n := 0
	for _, s := range c.batch {
		n += len(s.values)
	}
	return n
}

// mergeLabels merges per-push labels with the default client labels.
// Per-push labels take precedence.
func (c *Client) mergeLabels(extra map[string]string) map[string]string {
	merged := make(map[string]string, len(c.cfg.Labels)+len(extra))
	for k, v := range c.cfg.Labels {
		merged[k] = v
	}
	for k, v := range extra {
		merged[k] = v
	}
	return merged
}

// labelsKey builds a deterministic string key from a label map for batching.
func labelsKey(labels map[string]string) string {
	keys := make([]string, 0, len(labels))
	for k := range labels {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	for i, k := range keys {
		if i > 0 {
			b.WriteByte('\x00')
		}
		b.WriteString(k)
		b.WriteByte('=')
		b.WriteString(labels[k])
	}
	return b.String()
}
