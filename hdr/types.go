package hdr

import (
	"container/list"
	"math"
	"sync"
)

// PixelFormat identifies the component storage layout of a raw image buffer.
type PixelFormat uint8

// Supported raw pixel component formats.
const (
	PixelUint8   PixelFormat = 1
	PixelFloat16 PixelFormat = 2
	PixelFloat32 PixelFormat = 3

	// MaxImageChannels caps per-pixel channels supported by Decode and ProbeRawPixel.
	MaxImageChannels uint32 = 4
	// MaxImagePixels caps total pixel count per frame (64 Mi pixels) to prevent OOM.
	MaxImagePixels uint64 = 64 << 20
	// DefaultCacheBudgetBytes is the default 64 MiB memory cap for FrameCache.
	DefaultCacheBudgetBytes int64 = 64 << 20
	// DefaultMaxFrameBytes caps single encoded OpenEXR stream reads (128 MiB) to prevent OOM.
	DefaultMaxFrameBytes int64 = 128 << 20
)

// BytesPerComponent returns the byte width of a single channel component.
func (f PixelFormat) BytesPerComponent() uint32 {
	switch f {
	case PixelUint8:
		return 1
	case PixelFloat16:
		return 2
	case PixelFloat32:
		return 4
	default:
		return 0
	}
}

// RawImage describes a raw interleaved pixel buffer for HDR decoding.
type RawImage struct {
	Pixels   []byte
	Width    uint32
	Height   uint32
	Channels uint32
	Format   PixelFormat
}

// float16ToFloat32 converts an IEEE 754 binary16 bit pattern to float32
// without external dependencies, preserving normals, subnormals, signed zero, Inf, and NaN.
func float16ToFloat32(bits uint16) float32 {
	sign := uint32(bits>>15) << 31
	exp := uint32((bits >> 10) & 0x1F)
	frac := uint32(bits & 0x03FF)

	switch exp {
	case 0:
		if frac == 0 {
			return math.Float32frombits(sign)
		}
		// Subnormal binary16 -> normalize to float32.
		e := uint32(127 - 14)
		for (frac & 0x0400) == 0 {
			frac <<= 1
			e--
		}
		frac &= 0x03FF
		return math.Float32frombits(sign | (e << 23) | (frac << 13))
	case 0x1F:
		if frac == 0 {
			return math.Float32frombits(sign | 0x7F800000)
		}
		return math.Float32frombits(sign | 0x7FC00000 | (frac << 13))
	default:
		return math.Float32frombits(sign | ((exp + (127 - 15)) << 23) | (frac << 13))
	}
}

type cacheEntry struct {
	frame *DecodedFrame
	key   string
	bytes int64
}

// FrameCache is a thread-safe byte-bounded LRU cache for DecodedFrame instances.
type FrameCache struct {
	order   *list.List
	entries map[string]*list.Element
	budget  int64
	used    int64
	mu      sync.Mutex
}

// NewFrameCache creates an LRU cache bounded to budgetBytes (defaults to DefaultCacheBudgetBytes when <= 0).
func NewFrameCache(budgetBytes int64) *FrameCache {
	if budgetBytes <= 0 {
		budgetBytes = DefaultCacheBudgetBytes
	}
	return &FrameCache{
		order:   list.New(),
		entries: make(map[string]*list.Element),
		budget:  budgetBytes,
	}
}

// Get retrieves a cached frame by key and promotes it as most recently used.
func (c *FrameCache) Get(key string) (*DecodedFrame, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	elem, ok := c.entries[key]
	if !ok {
		return nil, false
	}
	c.order.MoveToFront(elem)
	ent, ok := elem.Value.(*cacheEntry)
	if !ok {
		return nil, false
	}
	return ent.frame, true
}

// Put inserts or replaces a frame in the cache, evicting oldest entries until within budget.
func (c *FrameCache) Put(key string, frame *DecodedFrame) {
	if frame == nil {
		return
	}
	size := int64(len(frame.RGBA)) * 4
	if size <= 0 || size > c.budget {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if elem, ok := c.entries[key]; ok {
		if ent, okEnt := elem.Value.(*cacheEntry); okEnt {
			c.used -= ent.bytes
			ent.frame = frame
			ent.bytes = size
			c.used += size
		}
		c.order.MoveToFront(elem)
	} else {
		ent := &cacheEntry{key: key, frame: frame, bytes: size}
		elem := c.order.PushFront(ent)
		c.entries[key] = elem
		c.used += size
	}
	for c.used > c.budget && c.order.Len() > 0 {
		back := c.order.Back()
		if back == nil {
			break
		}
		c.order.Remove(back)
		if ent, ok := back.Value.(*cacheEntry); ok {
			delete(c.entries, ent.key)
			c.used -= ent.bytes
		}
	}
}

// UsedBytes returns the current resident pixel buffer bytes in the cache.
func (c *FrameCache) UsedBytes() int64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.used
}
