package vfs

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/dervgen/solum/core/internal/testutil"
)

func TestS3FS_SigV4Contract(t *testing.T) {
	baseG := runtime.NumGoroutine()
	defer testutil.VerifyNoGoroutineLeaks(t, baseG)

	var (
		mu      sync.Mutex
		objects = make(map[string][]byte)
		auths   []string
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		auths = append(auths, r.Header.Get("Authorization"))
		mu.Unlock()

		if !strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 Credential=AKIA_TEST/") {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if r.Header.Get("X-Amz-Date") == "" || r.Header.Get("X-Amz-Content-Sha256") == "" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}

		path := strings.TrimPrefix(r.URL.Path, "/")
		if path == "render-results" && r.URL.Query().Get("list-type") == "2" {
			prefix := r.URL.Query().Get("prefix")
			mu.Lock()
			var contents []listObjectXML
			for k, data := range objects {
				if strings.HasPrefix(k, prefix) {
					contents = append(contents, listObjectXML{
						Key:          k,
						ETag:         `"deadbeef"`,
						Size:         int64(len(data)),
						LastModified: "2026-12-01T00:00:00Z",
					})
				}
			}
			mu.Unlock()
			out, _ := xml.Marshal(listBucketResultV2{Contents: contents})
			w.Header().Set("Content-Type", "application/xml")
			_, _ = w.Write(out)
			return
		}

		if !strings.HasPrefix(path, "render-results/") {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		key := strings.TrimPrefix(path, "render-results/")

		mu.Lock()
		defer mu.Unlock()
		switch r.Method {
		case http.MethodPut:
			b, _ := io.ReadAll(r.Body)
			objects[key] = b
			w.Header().Set("ETag", `"deadbeef"`)
			w.WriteHeader(http.StatusOK)
		case http.MethodGet:
			b, ok := objects[key]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Length", strconv.Itoa(len(b)))
			_, _ = w.Write(b)
		case http.MethodHead:
			b, ok := objects[key]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Length", strconv.Itoa(len(b)))
			w.Header().Set("ETag", `"deadbeef"`)
			w.WriteHeader(http.StatusOK)
		case http.MethodDelete:
			if _, ok := objects[key]; !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			delete(objects, key)
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	defer srv.Close()

	store, err := OpenURI(
		context.Background(),
		"s3://render-results/run-42",
		WithS3Config(S3Config{
			HTTPClient:      srv.Client(),
			Endpoint:        srv.URL,
			Region:          "us-west-2",
			AccessKeyID:     "AKIA_TEST",
			SecretAccessKey: "SECRET_TEST",
			PathStyle:       true,
		}),
	)
	if err != nil {
		t.Fatalf("OpenURI s3: %v", err)
	}

	ctx := context.Background()
	payload := []byte("exr-binary-data")
	info, err := store.Put(ctx, "frames/f001.exr", bytes.NewReader(payload), &PutOptions{
		ContentLength: int64(len(payload)),
	})
	if err != nil {
		t.Fatalf("S3 Put: %v", err)
	}
	if info.ETag != "deadbeef" {
		t.Fatalf("S3 Put ETag = %q", info.ETag)
	}

	st, err := store.Stat(ctx, "frames/f001.exr")
	if err != nil {
		t.Fatalf("S3 Stat: %v", err)
	}
	if st.Size != int64(len(payload)) {
		t.Fatalf("S3 Stat size = %d", st.Size)
	}

	rc, _, err := store.Open(ctx, "frames/f001.exr")
	if err != nil {
		t.Fatalf("S3 Open: %v", err)
	}
	got, _ := io.ReadAll(rc)
	_ = rc.Close()
	if !bytes.Equal(got, payload) {
		t.Fatalf("S3 Open mismatch")
	}

	listed, err := store.List(ctx, "frames")
	if err != nil {
		t.Fatalf("S3 List: %v", err)
	}
	if len(listed) != 1 || listed[0].Path != "frames/f001.exr" {
		t.Fatalf("unexpected S3 List: %+v", listed)
	}

	if err := store.Delete(ctx, "frames/f001.exr"); err != nil {
		t.Fatalf("S3 Delete: %v", err)
	}
	if gotURI := store.URI("frames/f001.exr"); gotURI != "s3://render-results/run-42/frames/f001.exr" {
		t.Fatalf("S3 URI = %q", gotURI)
	}
	if len(auths) < 5 {
		t.Fatalf("expected >= 5 signed calls, got %d", len(auths))
	}
}

func TestS3FS_RespectsPathStyleFalseAndAvoidsDoubleEncoding(t *testing.T) {
	baseG := runtime.NumGoroutine()
	defer testutil.VerifyNoGoroutineLeaks(t, baseG)

	var gotRawURI string
	var gotHost string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHost = r.Host
		gotRawURI = r.RequestURI
		w.Header().Set("Content-Length", "2")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	store, err := NewS3(S3Config{
		HTTPClient:      srv.Client(),
		Endpoint:        srv.URL,
		Bucket:          "render-results",
		AccessKeyID:     "AKIA_TEST",
		SecretAccessKey: "SECRET_TEST",
		PathStyle:       false,
	})
	if err != nil {
		t.Fatalf("NewS3: %v", err)
	}
	// buildURL preserves bucket.<host> virtual-hosted addressing and avoids double-encoding %20 -> %2520.
	target, hostHdr := store.buildURL("my folder/shot%201.exr", nil)
	if !strings.HasPrefix(hostHdr, "render-results.") {
		t.Fatalf("expected virtual-hosted host prefix 'render-results.', got %q", hostHdr)
	}
	if strings.Contains(target, "%2520") && !strings.Contains(target, "shot%25201") {
		t.Fatalf("unexpected encoding mismatch in target %q", target)
	}
	if !strings.Contains(target, "/my%20folder/shot%25201.exr") {
		t.Fatalf("expected single percent encoding in virtual-host URL, got %q", target)
	}

	// Verify path-style HTTP round-trip preserves single percent-encoding without Go EscapedPath double-escaping.
	psStore, err := NewS3(S3Config{
		HTTPClient:      srv.Client(),
		Endpoint:        srv.URL,
		Bucket:          "render-results",
		AccessKeyID:     "AKIA_TEST",
		SecretAccessKey: "SECRET_TEST",
		PathStyle:       true,
	})
	if err != nil {
		t.Fatalf("NewS3 pathStyle: %v", err)
	}
	rc, _, err := psStore.Open(context.Background(), "my folder/file+1.exr")
	if err != nil {
		t.Fatalf("Open special key: %v", err)
	}
	_ = rc.Close()
	if gotHost == "" || gotRawURI != "/render-results/my%20folder/file%2B1.exr" {
		t.Fatalf("expected exact escaped RequestURI without double escaping, got %q", gotRawURI)
	}
}

func TestS3FS_PutZeroContentLengthPreservesPayload(t *testing.T) {
	baseG := runtime.NumGoroutine()
	defer testutil.VerifyNoGoroutineLeaks(t, baseG)

	var (
		mu       sync.Mutex
		received = make(map[string][]byte)
		gotLens  = make(map[string]int64)
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := strings.TrimPrefix(r.URL.Path, "/render-results/")
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		received[key] = b
		gotLens[key] = r.ContentLength
		mu.Unlock()
		w.Header().Set("ETag", `"etag-zero-cl"`)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	store, err := NewS3(S3Config{
		HTTPClient:      srv.Client(),
		Endpoint:        srv.URL,
		Bucket:          "render-results",
		AccessKeyID:     "AKIA_TEST",
		SecretAccessKey: "SECRET_TEST",
		PathStyle:       true,
	})
	if err != nil {
		t.Fatalf("NewS3: %v", err)
	}

	ctx := context.Background()
	payload := []byte("full-s3-payload-must-not-be-truncated")
	info, err := store.Put(ctx, "frames/f002.bin", bytes.NewReader(payload), &PutOptions{
		ContentType: "application/octet-stream",
	})
	if err != nil {
		t.Fatalf("S3 Put with zero-value ContentLength: %v", err)
	}
	if info.Size != int64(len(payload)) {
		t.Fatalf("S3 Put info.Size = %d, want %d", info.Size, len(payload))
	}

	// Non-seeker streaming reader with zero-value ContentLength must also preserve all bytes.
	streamPayload := []byte("streaming-s3-body-bytes")
	if _, err := store.Put(ctx, "frames/stream.bin", struct{ io.Reader }{bytes.NewReader(streamPayload)}, &PutOptions{
		ContentType: "application/octet-stream",
	}); err != nil {
		t.Fatalf("S3 Put streaming reader: %v", err)
	}

	// Empty reader must still upload 0 bytes cleanly.
	emptyInfo, err := store.Put(ctx, "frames/empty.bin", bytes.NewReader(nil), &PutOptions{
		ContentType: "application/octet-stream",
	})
	if err != nil {
		t.Fatalf("S3 Put empty reader: %v", err)
	}
	if emptyInfo.Size != 0 {
		t.Fatalf("S3 Put empty info.Size = %d, want 0", emptyInfo.Size)
	}

	mu.Lock()
	defer mu.Unlock()
	if !bytes.Equal(received["frames/f002.bin"], payload) {
		t.Fatalf("S3 Put payload = %q, want %q", received["frames/f002.bin"], payload)
	}
	if gotLens["frames/f002.bin"] != int64(len(payload)) {
		t.Fatalf("S3 Put request ContentLength = %d, want %d", gotLens["frames/f002.bin"], len(payload))
	}
	if !bytes.Equal(received["frames/stream.bin"], streamPayload) {
		t.Fatalf("S3 Put streaming payload = %q, want %q", received["frames/stream.bin"], streamPayload)
	}
	if len(received["frames/empty.bin"]) != 0 {
		t.Fatalf("S3 Put empty payload len = %d, want 0", len(received["frames/empty.bin"]))
	}
}

func TestS3FS_PutPreSeekedReaderAndZeroByteFile(t *testing.T) {
	baseG := runtime.NumGoroutine()
	defer testutil.VerifyNoGoroutineLeaks(t, baseG)

	type capturedPut struct {
		body          []byte
		contentLength int64
		sha256Header  string
	}
	var (
		mu       sync.Mutex
		captured = make(map[string]capturedPut)
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := strings.TrimPrefix(r.URL.Path, "/render-results/")
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		captured[key] = capturedPut{
			body:          b,
			contentLength: r.ContentLength,
			sha256Header:  r.Header.Get(s3HeaderAmzSHA256),
		}
		mu.Unlock()
		w.Header().Set("ETag", `"etag-seek"`)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	store, err := NewS3(S3Config{
		HTTPClient:      srv.Client(),
		Endpoint:        srv.URL,
		Bucket:          "render-results",
		AccessKeyID:     "AKIA_TEST",
		SecretAccessKey: "SECRET_TEST",
		PathStyle:       true,
	})
	if err != nil {
		t.Fatalf("NewS3: %v", err)
	}

	ctx := context.Background()
	full := []byte("HEADER:actual-payload-bytes")
	const skip = int64(len("HEADER:"))
	wantSuffix := full[skip:]
	wantSum := sha256.Sum256(wantSuffix)
	wantHash := hex.EncodeToString(wantSum[:])

	// 1. Pre-seeked *bytes.Reader uploads only bytes from caller's starting offset.
	br := bytes.NewReader(full)
	if _, seekErr := br.Seek(skip, io.SeekStart); seekErr != nil {
		t.Fatalf("bytes.Reader.Seek: %v", seekErr)
	}
	info, err := store.Put(ctx, "seek/bytes.bin", br, nil)
	if err != nil {
		t.Fatalf("S3 Put pre-seeked bytes.Reader: %v", err)
	}
	if info.Size != int64(len(wantSuffix)) {
		t.Fatalf("pre-seeked bytes info.Size = %d, want %d", info.Size, len(wantSuffix))
	}

	// 2. Pre-seeked *os.File uploads only bytes from caller's starting offset.
	seekPath := filepath.Join(t.TempDir(), "seek.bin")
	if err := os.WriteFile(seekPath, full, 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	seekFile, err := os.Open(seekPath)
	if err != nil {
		t.Fatalf("Open seekFile: %v", err)
	}
	defer func() { _ = seekFile.Close() }()
	if _, seekErr := seekFile.Seek(skip, io.SeekStart); seekErr != nil {
		t.Fatalf("os.File.Seek: %v", seekErr)
	}
	fileInfo, err := store.Put(ctx, "seek/file.bin", seekFile, nil)
	if err != nil {
		t.Fatalf("S3 Put pre-seeked os.File: %v", err)
	}
	if fileInfo.Size != int64(len(wantSuffix)) {
		t.Fatalf("pre-seeked file info.Size = %d, want %d", fileInfo.Size, len(wantSuffix))
	}

	// 3. 0-byte *os.File sets explicit Content-Length: 0 (not chunked -1).
	emptyPath := filepath.Join(t.TempDir(), "empty.bin")
	if err := os.WriteFile(emptyPath, nil, 0o600); err != nil {
		t.Fatalf("WriteFile empty: %v", err)
	}
	emptyFile, err := os.Open(emptyPath)
	if err != nil {
		t.Fatalf("Open emptyFile: %v", err)
	}
	defer func() { _ = emptyFile.Close() }()
	emptyInfo, err := store.Put(ctx, "seek/empty-file.bin", emptyFile, nil)
	if err != nil {
		t.Fatalf("S3 Put 0-byte os.File: %v", err)
	}
	if emptyInfo.Size != 0 {
		t.Fatalf("0-byte os.File info.Size = %d, want 0", emptyInfo.Size)
	}

	mu.Lock()
	defer mu.Unlock()
	for _, key := range []string{"seek/bytes.bin", "seek/file.bin"} {
		got := captured[key]
		if !bytes.Equal(got.body, wantSuffix) {
			t.Fatalf("%s uploaded body = %q, want %q", key, got.body, wantSuffix)
		}
		if got.contentLength != int64(len(wantSuffix)) {
			t.Fatalf("%s ContentLength = %d, want %d", key, got.contentLength, len(wantSuffix))
		}
		if got.sha256Header != wantHash {
			t.Fatalf("%s X-Amz-Content-Sha256 = %q, want %q", key, got.sha256Header, wantHash)
		}
	}

	gotEmpty := captured["seek/empty-file.bin"]
	if len(gotEmpty.body) != 0 {
		t.Fatalf("empty file body len = %d, want 0", len(gotEmpty.body))
	}
	if gotEmpty.contentLength != 0 {
		t.Fatalf("0-byte os.File request ContentLength = %d, want 0 (must not be chunked -1)", gotEmpty.contentLength)
	}
	if gotEmpty.sha256Header != s3EmptyPayloadHash {
		t.Fatalf("0-byte os.File X-Amz-Content-Sha256 = %q, want %q", gotEmpty.sha256Header, s3EmptyPayloadHash)
	}
}
