// Package pool provides generic sync.Pool wrappers with reset callbacks and
// size guards, plus a ready-to-use bounded bytes.Buffer pool.
package pool

import (
	"bytes"
	"sync"
)

const (
	// defaultByteBufferInitialCap is the default initial capacity for pooled
	// byte buffers.
	defaultByteBufferInitialCap = 512

	// defaultByteBufferMaxCap is the maximum capacity for a buffer to be
	// returned to the pool. Buffers exceeding this are discarded to prevent
	// unbounded memory retention.
	defaultByteBufferMaxCap = 64 << 10 // 64 KiB
)

// Pool is a type-safe wrapper around sync.Pool that guarantees objects
// are reset before reuse and optionally guards against returning
// oversized objects to the pool.
type Pool[T any] struct {
	pool    sync.Pool
	reset   func(*T)
	canKeep func(*T) bool
}

// Config configures a Pool instance.
type Config[T any] struct {
	// New creates a new T. Required.
	New func() *T

	// Reset is called on Get to ensure the returned object is clean.
	// Optional; if nil, objects are returned as-is from the pool.
	Reset func(*T)

	// CanKeep is called on Put to decide whether to return the object to the
	// pool. Return false to discard oversized or corrupted objects.
	// Optional; if nil, all non-nil objects are kept.
	CanKeep func(*T) bool
}

// New creates a Pool with the given configuration.
func New[T any](cfg Config[T]) *Pool[T] {
	p := &Pool[T]{
		reset:   cfg.Reset,
		canKeep: cfg.CanKeep,
	}
	p.pool.New = func() any {
		return cfg.New()
	}
	return p
}

// Get retrieves an object from the pool, calling Reset on it if configured.
// The returned object is guaranteed to be in a clean state.
func (p *Pool[T]) Get() *T {
	v, ok := p.pool.Get().(*T)
	if !ok {
		return nil
	}
	if p.reset != nil {
		p.reset(v)
	}
	return v
}

// Put resets and returns an object to the pool. Nil values are silently ignored.
// If a CanKeep guard is configured and returns false, the object is discarded.
func (p *Pool[T]) Put(v *T) {
	if v == nil {
		return
	}
	if p.canKeep != nil && !p.canKeep(v) {
		return
	}
	if p.reset != nil {
		p.reset(v)
	}
	p.pool.Put(v)
}

// ByteBufferPool is a bounded pool of bytes.Buffer instances that discards
// buffers exceeding the maximum capacity to prevent unbounded memory growth.
type ByteBufferPool struct {
	pool *Pool[bytes.Buffer]
}

// NewByteBufferPool creates a new ByteBufferPool. initialCap is the starting
// capacity of each buffer; maxCap is the maximum capacity a buffer may have
// to be returned to the pool (buffers grown beyond maxCap are discarded).
//
// If initialCap <= 0, defaults to 512. If maxCap <= 0, defaults to 64 KiB.
func NewByteBufferPool(initialCap, maxCap int) *ByteBufferPool {
	if initialCap <= 0 {
		initialCap = defaultByteBufferInitialCap
	}
	if maxCap <= 0 {
		maxCap = defaultByteBufferMaxCap
	}

	return &ByteBufferPool{
		pool: New(Config[bytes.Buffer]{
			New: func() *bytes.Buffer {
				return bytes.NewBuffer(make([]byte, 0, initialCap))
			},
			Reset: func(b *bytes.Buffer) {
				b.Reset()
			},
			CanKeep: func(b *bytes.Buffer) bool {
				return b.Cap() <= maxCap
			},
		}),
	}
}

// Get retrieves a reset buffer from the pool, ready for use.
func (p *ByteBufferPool) Get() *bytes.Buffer {
	return p.pool.Get()
}

// Put returns a buffer to the pool. Nil values are silently ignored.
// Buffers whose capacity exceeds maxCap are discarded.
func (p *ByteBufferPool) Put(buf *bytes.Buffer) {
	p.pool.Put(buf)
}
