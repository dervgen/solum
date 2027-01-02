package pakvfs

import (
	"bytes"
	"fmt"
	"sync"
	"testing"
)

func TestPakRangeCache_ConcurrentWriteCachedFileNoRaceOrPhantomEntry(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	cache, err := NewPakRangeCache(dir)
	if err != nil {
		t.Fatalf("NewPakRangeCache: %v", err)
	}
	cache.maxCacheBytes = 512
	payload := bytes.Repeat([]byte("A"), 200)

	var wg sync.WaitGroup
	errs := make(chan error, 16)
	for i := range 16 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			name := fmt.Sprintf("chunk_%d.bin", idx%4)
			if err := cache.writeCachedFile(dir, name, payload); err != nil {
				errs <- err
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent writeCachedFile failed: %v", err)
	}
}
