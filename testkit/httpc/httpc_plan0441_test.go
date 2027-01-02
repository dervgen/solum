package httpc

import (
	"sync"
	"testing"
	"time"
)

func TestClientCloneDoesNotMutateParentHTTPClient(t *testing.T) {
	t.Parallel()

	base := New("http://127.0.0.1:8080", WithTimeout(10*time.Second))
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			cloned := base.Clone(WithTimeout(time.Duration(n+1) * time.Second))
			if cloned.hc == base.hc {
				t.Errorf("clone %d shared *http.Client pointer with parent", n)
			}
		}(i)
	}
	wg.Wait()
	if base.hc.Timeout != 10*time.Second {
		t.Fatalf("parent timeout mutated to %v", base.hc.Timeout)
	}
}
