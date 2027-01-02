package vfs

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"testing"
)

func TestLocal_ConcurrentCloseAndReadNoRace(t *testing.T) {
	t.Parallel()

	loc, err := NewLocal(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocal: %v", err)
	}
	ctx := context.Background()
	if _, err := loc.Put(ctx, "hello.txt", bytes.NewReader([]byte("world")), nil); err != nil {
		t.Fatalf("Put: %v", err)
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for range 50 {
			_, _ = loc.Stat(ctx, "hello.txt")
		}
	}()
	go func() {
		defer wg.Done()
		_ = loc.Close()
	}()
	wg.Wait()
}

func TestNewS3_RejectsInvalidBucketChars(t *testing.T) {
	t.Parallel()

	for _, bad := range []string{"bad/bucket", "bad@bucket", "bad?bucket", "bad#bucket", "bad bucket"} {
		_, err := NewS3(S3Config{
			Bucket:   bad,
			Endpoint: "https://s3.example.com",
		})
		if !errors.Is(err, ErrInvalidPath) {
			t.Fatalf("expected ErrInvalidPath for bucket %q, got %v", bad, err)
		}
	}
}
