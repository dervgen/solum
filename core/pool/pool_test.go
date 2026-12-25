package pool

import (
	"bytes"
	"testing"
)

func TestPool_GetPut(t *testing.T) {
	p := New(Config[bytes.Buffer]{
		New: func() *bytes.Buffer {
			return bytes.NewBuffer(make([]byte, 0, 128))
		},
		Reset: func(b *bytes.Buffer) {
			b.Reset()
		},
	})

	buf := p.Get()
	if buf == nil {
		t.Fatal("Get returned nil")
	}
	if buf.Len() != 0 {
		t.Fatalf("expected empty buffer after Get, got len=%d", buf.Len())
	}

	buf.WriteString("hello")
	p.Put(buf)

	// Get again — should be reset.
	buf2 := p.Get()
	if buf2.Len() != 0 {
		t.Fatalf("expected reset buffer, got len=%d", buf2.Len())
	}
}

func TestPool_PutNil(_ *testing.T) {
	p := New(Config[bytes.Buffer]{
		New: func() *bytes.Buffer {
			return &bytes.Buffer{}
		},
	})

	// Should not panic.
	p.Put(nil)
}

func TestPool_CanKeepGuard(t *testing.T) {
	const maxCap = 1024
	var discarded int

	p := New(Config[bytes.Buffer]{
		New: func() *bytes.Buffer {
			return bytes.NewBuffer(make([]byte, 0, 64))
		},
		Reset: func(b *bytes.Buffer) {
			b.Reset()
		},
		CanKeep: func(b *bytes.Buffer) bool {
			if b.Cap() > maxCap {
				discarded++
				return false
			}
			return true
		},
	})

	buf := p.Get()
	// Grow beyond maxCap.
	buf.Write(make([]byte, maxCap+1))
	p.Put(buf)

	if discarded != 1 {
		t.Fatalf("expected 1 discard, got %d", discarded)
	}
}

func TestByteBufferPool_Basic(t *testing.T) {
	p := NewByteBufferPool(256, 4096)

	buf := p.Get()
	if buf == nil {
		t.Fatal("Get returned nil")
	}
	if buf.Len() != 0 {
		t.Fatalf("expected empty buffer, got len=%d", buf.Len())
	}

	buf.WriteString("test data")
	p.Put(buf)

	buf2 := p.Get()
	if buf2.Len() != 0 {
		t.Fatalf("expected reset buffer after Put/Get, got len=%d", buf2.Len())
	}
}

func TestByteBufferPool_OversizedDiscard(t *testing.T) {
	const maxCap = 1024
	p := NewByteBufferPool(64, maxCap)

	buf := p.Get()
	// Grow the buffer well beyond maxCap.
	buf.Write(make([]byte, maxCap*2))
	p.Put(buf)

	// Get a new buffer — should be a fresh one (not the oversized one).
	buf2 := p.Get()
	if buf2.Cap() > maxCap {
		t.Fatalf("expected fresh buffer with cap <= %d, got cap=%d", maxCap, buf2.Cap())
	}
}

func TestPool_PutResetsBeforeStoring(t *testing.T) {
	var resetCalls int
	p := New(Config[bytes.Buffer]{
		New: func() *bytes.Buffer { return &bytes.Buffer{} },
		Reset: func(b *bytes.Buffer) {
			resetCalls++
			b.Reset()
		},
	})
	buf := p.Get()
	beforePut := resetCalls
	buf.WriteString("sensitive-secret")
	p.Put(buf)
	if resetCalls != beforePut+1 {
		t.Fatalf("expected Put to invoke Reset immediately, resetCalls %d -> %d", beforePut, resetCalls)
	}
	if buf.Len() != 0 {
		t.Fatalf("expected buffer reset inside Put, got len=%d", buf.Len())
	}
}

func TestByteBufferPool_PutNil(_ *testing.T) {
	p := NewByteBufferPool(0, 0)
	// Should not panic.
	p.Put(nil)
}

func TestByteBufferPool_Defaults(t *testing.T) {
	p := NewByteBufferPool(0, 0)
	buf := p.Get()
	if buf == nil {
		t.Fatal("Get returned nil")
	}
	// Should have default initial cap.
	if buf.Cap() < defaultByteBufferInitialCap {
		t.Fatalf("expected cap >= %d, got %d", defaultByteBufferInitialCap, buf.Cap())
	}
}

func BenchmarkByteBufferPool_GetPut(b *testing.B) {
	p := NewByteBufferPool(512, 64<<10)

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		buf := p.Get()
		buf.WriteString("benchmark payload data for pool test")
		p.Put(buf)
	}
}

func BenchmarkByteBufferPool_NoPool(b *testing.B) {
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		buf := bytes.NewBuffer(make([]byte, 0, 512))
		buf.WriteString("benchmark payload data for pool test")
		_ = buf
	}
}
