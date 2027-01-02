// Package ratelimit provides in-memory token bucket and Redis-backed atomic
// sliding-window rate limiting with standard net/http middleware.
package ratelimit

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log/slog"
	"math"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	solumerrors "github.com/dervgen/solum/core/errors"
	"github.com/redis/go-redis/v9"
)

// TokenBucket implements a thread-safe token bucket rate limiter.
type TokenBucket struct {
	last   time.Time
	now    func() time.Time
	rate   float64
	tokens float64
	burst  int
	mu     sync.Mutex
}

// NewTokenBucket creates a TokenBucket with rate (tokens/sec) and burst.
func NewTokenBucket(rate float64, burst int) *TokenBucket {
	return newTokenBucketWithClock(rate, burst, time.Now)
}

func newTokenBucketWithClock(rate float64, burst int, nowFn func() time.Time) *TokenBucket {
	if math.IsNaN(rate) || math.IsInf(rate, 0) || rate < 0 {
		rate = 0
	}
	if burst < 0 {
		burst = 0
	}
	if nowFn == nil {
		nowFn = time.Now
	}
	return &TokenBucket{
		last:   nowFn(),
		now:    nowFn,
		rate:   rate,
		burst:  burst,
		tokens: float64(burst),
	}
}

func (tb *TokenBucket) currentTime() time.Time {
	if tb.now != nil {
		return tb.now()
	}
	return time.Now()
}

// Allow reports whether a single token can be consumed.
func (tb *TokenBucket) Allow() bool {
	if tb == nil {
		return false
	}
	tb.mu.Lock()
	defer tb.mu.Unlock()
	if tb.burst <= 0 {
		return false
	}
	now := tb.currentTime()
	if tb.rate > 0 {
		elapsed := now.Sub(tb.last).Seconds()
		if elapsed > 0 {
			tb.tokens = math.Min(float64(tb.burst), tb.tokens+elapsed*tb.rate)
		}
	}
	tb.last = now
	if tb.tokens >= 1 {
		tb.tokens--
		return true
	}
	return false
}

// Wait blocks until a token is available or ctx is canceled.
func (tb *TokenBucket) Wait(ctx context.Context) error {
	if tb == nil {
		<-ctx.Done()
		return ctx.Err()
	}
	for {
		if tb.Allow() {
			return nil
		}
		tb.mu.Lock()
		rate := tb.rate
		burst := tb.burst
		deficit := 1.0 - tb.tokens
		tb.mu.Unlock()
		if rate <= 0 || burst <= 0 {
			<-ctx.Done()
			return ctx.Err()
		}
		wait := time.Duration(deficit / rate * float64(time.Second))
		if wait < time.Millisecond {
			wait = time.Millisecond
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

// MiddlewareHTTP enforces tb on a standard net/http handler.
func MiddlewareHTTP(tb *TokenBucket, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if tb != nil && !tb.Allow() {
			solumerrors.WriteCodeHTTP(w, http.StatusTooManyRequests, solumerrors.ECRateLimitExceeded, "rate limit exceeded", nil, "")
			return
		}
		if next != nil {
			next.ServeHTTP(w, r)
		}
	})
}

var slidingWindowScript = redis.NewScript(`
local key = KEYS[1]
local window_start = ARGV[1]
local limit = tonumber(ARGV[2])
local now_score = tonumber(ARGV[3])
local member = ARGV[4]
local ttl_ms = tonumber(ARGV[5])

redis.call('ZREMRANGEBYSCORE', key, '-inf', window_start)
local count = redis.call('ZCARD', key)
if count >= limit then
	return 0
end
redis.call('ZADD', key, now_score, member)
if ttl_ms > 0 then
	redis.call('PEXPIRE', key, ttl_ms)
end
return 1
`)

// SlidingWindow implements an atomic distributed sliding window rate limiter using Redis.
type SlidingWindow struct {
	rdb        *redis.Client
	instanceID string
	windowSize time.Duration
	limit      int64
	seq        atomic.Uint64
}

// NewSlidingWindow creates a Redis-backed sliding window rate limiter.
func NewSlidingWindow(rdb *redis.Client, windowSize time.Duration, limit int64) *SlidingWindow {
	var buf [6]byte
	var instanceID string
	if _, err := rand.Read(buf[:]); err != nil {
		instanceID = strconv.FormatInt(time.Now().UnixNano(), 36)
	} else {
		instanceID = hex.EncodeToString(buf[:])
	}
	return &SlidingWindow{
		rdb:        rdb,
		instanceID: instanceID,
		windowSize: windowSize,
		limit:      limit,
	}
}

// WindowSize returns the configured sliding window duration.
func (sw *SlidingWindow) WindowSize() time.Duration {
	if sw == nil {
		return 0
	}
	return sw.windowSize
}

// Allow atomically checks quota and records the request inside Redis.
func (sw *SlidingWindow) Allow(ctx context.Context, key string) (bool, error) {
	if sw == nil || sw.rdb == nil {
		return false, fmt.Errorf("ratelimit: redis client is nil")
	}
	if sw.limit <= 0 {
		return false, nil
	}
	now := time.Now()
	nowMicro := now.UnixMicro()
	windowStart := now.Add(-sw.windowSize).UnixMicro()
	seq := sw.seq.Add(1)
	member := fmt.Sprintf("%s-%d-%d", sw.instanceID, nowMicro, seq)
	redisKey := "ratelimit:" + key
	ttlMs := (sw.windowSize + time.Second).Milliseconds()
	if ttlMs < 1000 {
		ttlMs = 1000
	}
	res, err := slidingWindowScript.Run(
		ctx,
		sw.rdb,
		[]string{redisKey},
		strconv.FormatInt(windowStart, 10),
		sw.limit,
		nowMicro,
		member,
		ttlMs,
	).Int64()
	if err != nil {
		return false, fmt.Errorf("ratelimit: redis eval: %w", err)
	}
	return res == 1, nil
}

// KeyedHTTPOption configures optional behaviors for KeyedHTTPMiddlewareWithOptions.
type KeyedHTTPOption func(*keyedHTTPConfig)

type keyedHTTPConfig struct {
	failClosed bool
}

// WithFailClosed makes KeyedHTTPMiddlewareWithOptions return 503 Service Unavailable
// when the Redis rate-limit backend is unreachable instead of failing open.
func WithFailClosed() KeyedHTTPOption {
	return func(cfg *keyedHTTPConfig) {
		cfg.failClosed = true
	}
}

// KeyedHTTPMiddleware enforces per-key rate limits via sw on a standard net/http handler.
func KeyedHTTPMiddleware(sw *SlidingWindow, keyFn func(*http.Request) string, next http.Handler) http.Handler {
	return KeyedHTTPMiddlewareWithOptions(sw, keyFn, next)
}

// KeyedHTTPMiddlewareWithOptions enforces per-key rate limits via sw with configurable
// backend-error policy (such as WithFailClosed for security-sensitive auth endpoints).
func KeyedHTTPMiddlewareWithOptions(sw *SlidingWindow, keyFn func(*http.Request) string, next http.Handler, opts ...KeyedHTTPOption) http.Handler {
	var cfg keyedHTTPConfig
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if sw == nil {
			if next != nil {
				next.ServeHTTP(w, r)
			}
			return
		}
		key := ""
		if keyFn != nil {
			key = strings.TrimSpace(keyFn(r))
		}
		if key == "" {
			host, _, err := net.SplitHostPort(r.RemoteAddr)
			if err == nil && host != "" {
				key = host
			} else {
				key = r.RemoteAddr
			}
		}
		allowed, err := sw.Allow(r.Context(), key)
		if err != nil {
			if cfg.failClosed {
				slog.WarnContext(r.Context(), "ratelimit redis backend error; failing closed", "key", key, "error", err)
				solumerrors.WriteCodeHTTP(w, http.StatusServiceUnavailable, solumerrors.ECInternalError, "rate limit backend unavailable", nil, "")
				return
			}
			slog.WarnContext(r.Context(), "ratelimit redis backend error; failing open", "key", key, "error", err)
			if next != nil {
				next.ServeHTTP(w, r)
			}
			return
		}
		if !allowed {
			retryAfter := int(math.Ceil(sw.windowSize.Seconds()))
			if retryAfter < 1 {
				retryAfter = 1
			}
			w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
			solumerrors.WriteCodeHTTP(w, http.StatusTooManyRequests, solumerrors.ECRateLimitExceeded, "rate limit exceeded", nil, "")
			return
		}
		if next != nil {
			next.ServeHTTP(w, r)
		}
	})
}
