package vfs

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/dervgen/solum/core/internal/testutil"
	"github.com/dervgen/solum/core/netguard"
)

func TestCleanPath(t *testing.T) {
	baseG := runtime.NumGoroutine()
	defer testutil.VerifyNoGoroutineLeaks(t, baseG)

	good := map[string]string{
		"a/b/c.exr":   "a/b/c.exr",
		"/a/b/c.exr":  "a/b/c.exr",
		"///foo/bar/": "foo/bar",
		"single":      "single",
	}
	for in, want := range good {
		got, err := CleanPath(in)
		if err != nil {
			t.Fatalf("CleanPath(%q) unexpected err: %v", in, err)
		}
		if got != want {
			t.Fatalf("CleanPath(%q) = %q, want %q", in, got, want)
		}
	}

	bad := []string{
		"",
		"/",
		".",
		"..",
		"../secret",
		"a/../b",
		"a/./b",
		"a//b",
		`a\b`,
		"a\x00b",
	}
	for _, in := range bad {
		if _, err := CleanPath(in); !errors.Is(err, ErrInvalidPath) {
			t.Fatalf("CleanPath(%q) err = %v, want ErrInvalidPath", in, err)
		}
	}
}

func runFSContractTests(t *testing.T, store FS) {
	t.Helper()
	ctx := context.Background()

	payload := []byte("hello-vfs-payload-0123456789")
	info, err := store.Put(ctx, "sub/dir/frame_0001.exr", bytes.NewReader(payload), &PutOptions{
		ContentType:   "image/x-exr",
		ContentLength: int64(len(payload)),
	})
	if err != nil {
		t.Fatalf("Put: %v", err)
	}
	if info.Path != "sub/dir/frame_0001.exr" || info.Size != int64(len(payload)) {
		t.Fatalf("unexpected Put FileInfo: %+v", info)
	}

	statInfo, err := store.Stat(ctx, "sub/dir/frame_0001.exr")
	if err != nil {
		t.Fatalf("Stat: %v", err)
	}
	if statInfo.Size != int64(len(payload)) {
		t.Fatalf("Stat size = %d, want %d", statInfo.Size, len(payload))
	}

	rc, openInfo, err := store.Open(ctx, "sub/dir/frame_0001.exr")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	got, readErr := io.ReadAll(rc)
	_ = rc.Close()
	if readErr != nil {
		t.Fatalf("ReadAll: %v", readErr)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("Open content = %q, want %q", got, payload)
	}
	if openInfo.Path != "sub/dir/frame_0001.exr" {
		t.Fatalf("Open Info path = %q", openInfo.Path)
	}

	if _, err := store.Put(ctx, "sub/other.txt", strings.NewReader("abc"), &PutOptions{ContentLength: 3}); err != nil {
		t.Fatalf("Put second: %v", err)
	}

	listed, err := store.List(ctx, "sub")
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(listed) != 2 || listed[0].Path != "sub/dir/frame_0001.exr" || listed[1].Path != "sub/other.txt" {
		t.Fatalf("unexpected List output: %+v", listed)
	}

	iofs := AsIOFS(ctx, store)
	rf, ok := iofs.(fs.ReadFileFS)
	if !ok {
		t.Fatal("AsIOFS should implement fs.ReadFileFS")
	}
	fromIOFS, err := rf.ReadFile("sub/dir/frame_0001.exr")
	if err != nil {
		t.Fatalf("iofs ReadFile: %v", err)
	}
	if !bytes.Equal(fromIOFS, payload) {
		t.Fatalf("iofs ReadFile mismatch")
	}

	if err := store.Delete(ctx, "sub/other.txt"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, err := store.Stat(ctx, "sub/other.txt"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Stat after Delete = %v, want ErrNotFound", err)
	}
	if _, _, err := store.Open(ctx, "../escape"); !errors.Is(err, ErrInvalidPath) {
		t.Fatalf("Open traversal err = %v, want ErrInvalidPath", err)
	}
}

func TestMemFS(t *testing.T) {
	baseG := runtime.NumGoroutine()
	defer testutil.VerifyNoGoroutineLeaks(t, baseG)

	store, err := OpenURI(context.Background(), "mem://test-bucket")
	if err != nil {
		t.Fatalf("OpenURI mem: %v", err)
	}
	runFSContractTests(t, store)
	if got := store.URI("a/b.txt"); got != "mem://test-bucket/a/b.txt" {
		t.Fatalf("URI = %q", got)
	}
}

func TestLocalFS(t *testing.T) {
	baseG := runtime.NumGoroutine()
	defer testutil.VerifyNoGoroutineLeaks(t, baseG)

	root := t.TempDir()
	store, err := OpenURI(context.Background(), "file://"+root)
	if err != nil {
		t.Fatalf("OpenURI file: %v", err)
	}
	runFSContractTests(t, store)

	// Verify symlink escape outside root fails cleanly on Open.
	outsideDir := t.TempDir()
	outside := filepath.Join(outsideDir, "secret.txt")
	if err := os.WriteFile(outside, []byte("top-secret"), 0o600); err != nil {
		t.Fatalf("write outside: %v", err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "escape-link.txt")); err == nil {
		if _, _, err := store.Open(context.Background(), "escape-link.txt"); err == nil {
			t.Fatal("expected symlink escape open to fail via os.OpenRoot")
		}
	}

	// Verify symlink escape outside root fails cleanly on Put without creating files or dirs outside root.
	escapeDirTarget := t.TempDir()
	if err := os.Symlink(escapeDirTarget, filepath.Join(root, "escape-dir")); err == nil {
		if _, err := store.Put(context.Background(), "escape-dir/nested/pwn.txt", strings.NewReader("pwned"), nil); err == nil {
			t.Fatal("expected Local.Put through symlink dir pointing outside root to fail")
		}
		if _, err := store.Put(context.Background(), "escape-dir/direct.txt", strings.NewReader("pwned"), nil); err == nil {
			t.Fatal("expected Local.Put directly into symlink dir pointing outside root to fail")
		}
		entries, readErr := os.ReadDir(escapeDirTarget)
		if readErr != nil {
			t.Fatalf("ReadDir escape target: %v", readErr)
		}
		if len(entries) != 0 {
			t.Fatalf("Local.Put leaked %d entries outside root via symlink: %+v", len(entries), entries)
		}
	}

	// Verify failed Put cleans up its temporary file inside root.
	errReader := failingReader{err: errors.New("boom")}
	if _, err := store.Put(context.Background(), "cleanup/fail.bin", errReader, nil); err == nil {
		t.Fatal("expected Local.Put with failing reader to return error")
	}
	cleanupEntries, err := os.ReadDir(filepath.Join(root, "cleanup"))
	if err != nil {
		t.Fatalf("ReadDir cleanup: %v", err)
	}
	if len(cleanupEntries) != 0 {
		t.Fatalf("expected temp file cleanup after failed Local.Put, found %d entries", len(cleanupEntries))
	}
}

type failingReader struct {
	err error
}

func (f failingReader) Read(_ []byte) (int, error) {
	return 0, f.err
}

func TestHTTPFS(t *testing.T) {
	baseG := runtime.NumGoroutine()
	defer testutil.VerifyNoGoroutineLeaks(t, baseG)

	var mu sync.Mutex
	objects := make(map[string][]byte)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := strings.TrimPrefix(r.URL.Path, "/")
		mu.Lock()
		defer mu.Unlock()
		switch r.Method {
		case http.MethodPut:
			b, _ := io.ReadAll(r.Body)
			objects[key] = b
			w.Header().Set("ETag", `"etag-1"`)
			w.WriteHeader(http.StatusCreated)
		case http.MethodGet:
			b, ok := objects[key]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_, _ = w.Write(b)
		case http.MethodHead:
			b, ok := objects[key]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Length", string(rune('0'+len(b))))
			w.WriteHeader(http.StatusOK)
		case http.MethodDelete:
			delete(objects, key)
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	defer srv.Close()

	store, err := OpenURI(context.Background(), srv.URL, WithHTTPClient(srv.Client()))
	if err != nil {
		t.Fatalf("OpenURI http: %v", err)
	}
	ctx := context.Background()
	if _, err := store.Put(ctx, "task-1/out.bin", strings.NewReader("abc"), &PutOptions{ContentLength: 3}); err != nil {
		t.Fatalf("HTTP Put: %v", err)
	}
	rc, _, err := store.Open(ctx, "task-1/out.bin")
	if err != nil {
		t.Fatalf("HTTP Open: %v", err)
	}
	got, _ := io.ReadAll(rc)
	_ = rc.Close()
	if string(got) != "abc" {
		t.Fatalf("HTTP got = %q", got)
	}
	if err := store.Delete(ctx, "task-1/out.bin"); err != nil {
		t.Fatalf("HTTP Delete: %v", err)
	}

	// Zero-value PutOptions.ContentLength must preserve full payload bytes instead of truncating to 0.
	fullPayload := []byte("http-put-full-payload-without-explicit-length")
	putInfo, err := store.Put(ctx, "task-1/zero-cl.bin", bytes.NewReader(fullPayload), &PutOptions{
		ContentType: "application/octet-stream",
	})
	if err != nil {
		t.Fatalf("HTTP Put zero ContentLength: %v", err)
	}
	if putInfo.Size != int64(len(fullPayload)) {
		t.Fatalf("HTTP Put info.Size = %d, want %d", putInfo.Size, len(fullPayload))
	}
	rcFull, _, err := store.Open(ctx, "task-1/zero-cl.bin")
	if err != nil {
		t.Fatalf("HTTP Open zero-cl: %v", err)
	}
	gotFull, _ := io.ReadAll(rcFull)
	_ = rcFull.Close()
	if !bytes.Equal(gotFull, fullPayload) {
		t.Fatalf("HTTP Put zero ContentLength truncated payload: got %q, want %q", gotFull, fullPayload)
	}

	// Streaming non-standard io.Reader with zero-value ContentLength must also preserve all bytes.
	streamPayload := []byte("http-streaming-payload")
	if _, err := store.Put(ctx, "task-1/stream.bin", struct{ io.Reader }{bytes.NewReader(streamPayload)}, &PutOptions{
		ContentType: "application/octet-stream",
	}); err != nil {
		t.Fatalf("HTTP Put streaming: %v", err)
	}
	rcStream, _, err := store.Open(ctx, "task-1/stream.bin")
	if err != nil {
		t.Fatalf("HTTP Open stream: %v", err)
	}
	gotStream, _ := io.ReadAll(rcStream)
	_ = rcStream.Close()
	if !bytes.Equal(gotStream, streamPayload) {
		t.Fatalf("HTTP Put streaming payload = %q, want %q", gotStream, streamPayload)
	}

	if _, err := store.List(ctx, ""); !errors.Is(err, ErrUnsupportedScheme) {
		t.Fatalf("HTTP List err = %v, want ErrUnsupportedScheme", err)
	}
}

func TestHTTPFS_NEG36907_DefaultClientBlocksMetadataSSRF(t *testing.T) {
	baseG := runtime.NumGoroutine()
	defer testutil.VerifyNoGoroutineLeaks(t, baseG)

	ctx := context.Background()
	store, err := NewHTTP("http://169.254.169.254", nil)
	if err != nil {
		t.Fatalf("NewHTTP: %v", err)
	}
	defer store.client.CloseIdleConnections()

	if _, _, err := store.Open(ctx, "latest/meta-data/iam"); !errors.Is(err, netguard.ErrBlocked) {
		t.Fatalf("Open metadata expected netguard.ErrBlocked, got %v", err)
	}
	if _, err := store.Stat(ctx, "latest/meta-data/iam"); !errors.Is(err, netguard.ErrBlocked) {
		t.Fatalf("Stat metadata expected netguard.ErrBlocked, got %v", err)
	}
	if _, err := store.Put(ctx, "latest/meta-data/iam", strings.NewReader("x"), &PutOptions{ContentLength: 1}); !errors.Is(err, netguard.ErrBlocked) {
		t.Fatalf("Put metadata expected netguard.ErrBlocked, got %v", err)
	}
	if err := store.Delete(ctx, "latest/meta-data/iam"); !errors.Is(err, netguard.ErrBlocked) {
		t.Fatalf("Delete metadata expected netguard.ErrBlocked, got %v", err)
	}

	// Redirect from loopback server to cloud metadata must also be blocked.
	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://169.254.169.254/latest/meta-data/", http.StatusFound)
	}))
	defer redirector.Close()

	redirStore, err := NewHTTP(redirector.URL, nil)
	if err != nil {
		t.Fatalf("NewHTTP redirector: %v", err)
	}
	defer redirStore.client.CloseIdleConnections()

	if _, _, err := redirStore.Open(ctx, "bounce"); !errors.Is(err, netguard.ErrBlocked) {
		t.Fatalf("Open redirect to metadata expected netguard.ErrBlocked, got %v", err)
	}
}

func TestRedactURL_DelegatesToNetguard(t *testing.T) {
	inputs := []string{
		"",
		"  https://user:secret@s3.example.com/bucket/key?X-Amz-Signature=deadbeef#frag  ",
		"https://user:pass@host:badport/path?token=secret#frag",
		"://user:pass@host:badport?query=secret#frag",
		"1user:pass@host:badport?query=secret#frag",
	}
	for _, raw := range inputs {
		got := RedactURL(raw)
		want := netguard.RedactURL(raw)
		if got != want {
			t.Fatalf("vfs.RedactURL(%q) = %q, want netguard.RedactURL %q", raw, got, want)
		}
		if strings.Contains(got, "secret") || strings.Contains(got, "pass") || strings.Contains(got, "deadbeef") {
			t.Fatalf("vfs.RedactURL(%q) leaked credentials: %q", raw, got)
		}
	}
}
