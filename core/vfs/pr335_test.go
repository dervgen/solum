package vfs

import (
	"bytes"
	"context"
	"crypto/md5"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dervgen/solum/core/internal/testutil"
)

type countingReadSeeker struct {
	data  []byte
	pos   int64
	reads int64
}

func (c *countingReadSeeker) Read(p []byte) (int, error) {
	if c.pos >= int64(len(c.data)) {
		return 0, io.EOF
	}
	n := copy(p, c.data[c.pos:])
	c.pos += int64(n)
	c.reads += int64(n)
	return n, nil
}

func (c *countingReadSeeker) Seek(offset int64, whence int) (int64, error) {
	var target int64
	switch whence {
	case io.SeekStart:
		target = offset
	case io.SeekCurrent:
		target = c.pos + offset
	case io.SeekEnd:
		target = int64(len(c.data)) + offset
	default:
		return 0, errors.New("invalid whence")
	}
	if target < 0 {
		return 0, errors.New("negative seek")
	}
	c.pos = target
	return c.pos, nil
}

func TestS3FS_MultipartUploadSinglePassAndAbortOnError(t *testing.T) {
	baseG := runtime.NumGoroutine()
	defer testutil.VerifyNoGoroutineLeaks(t, baseG)

	var (
		mu          sync.Mutex
		initCount   int
		abortCount  int
		parts       = make(map[int][]byte)
		assembled   []byte
		failPartNum int
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		q := r.URL.Query()
		switch {
		case r.Method == http.MethodPost && q.Has("uploads"):
			initCount++
			w.Header().Set("Content-Type", "application/xml")
			_, _ = w.Write([]byte(`<InitiateMultipartUploadResult><UploadId>up-123</UploadId></InitiateMultipartUploadResult>`))
		case r.Method == http.MethodPut && q.Get("uploadId") == "up-123":
			pn, _ := strconv.Atoi(q.Get("partNumber"))
			if failPartNum > 0 && pn == failPartNum {
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte("injected part error"))
				return
			}
			b, _ := io.ReadAll(r.Body)
			parts[pn] = b
			sum := md5.Sum(b) //nolint:gosec // S3 ETag test simulation
			w.Header().Set("ETag", `"`+hex.EncodeToString(sum[:])+`"`)
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodPost && q.Get("uploadId") == "up-123":
			raw, _ := io.ReadAll(r.Body)
			var req s3CompleteMultipartUpload
			if err := xml.Unmarshal(raw, &req); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			assembled = nil
			for _, p := range req.Parts {
				assembled = append(assembled, parts[p.PartNumber]...)
			}
			w.Header().Set("Content-Type", "application/xml")
			_, _ = w.Write([]byte(`<CompleteMultipartUploadResult><ETag>"mp-etag-final"</ETag></CompleteMultipartUploadResult>`))
		case r.Method == http.MethodDelete && q.Get("uploadId") == "up-123":
			abortCount++
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer srv.Close()

	store, err := NewS3(S3Config{
		HTTPClient:         srv.Client(),
		Endpoint:           srv.URL,
		Bucket:             "render-results",
		AccessKeyID:        "AKIA_TEST",
		SecretAccessKey:    "SECRET_TEST",
		PathStyle:          true,
		MultipartThreshold: 32 * 1024,
		MultipartPartSize:  16 * 1024,
	})
	if err != nil {
		t.Fatalf("NewS3: %v", err)
	}

	payload := bytes.Repeat([]byte("EXR-DATA-0123456"), 2560)
	reader := &countingReadSeeker{data: payload}
	info, err := store.Put(context.Background(), "frames/large.exr", reader, &PutOptions{
		ContentType: "image/x-exr",
	})
	if err != nil {
		t.Fatalf("S3 multipart Put: %v", err)
	}
	if info.Size != int64(len(payload)) || info.ETag != "mp-etag-final" {
		t.Fatalf("unexpected multipart FileInfo: %+v", info)
	}
	if reader.reads != int64(len(payload)) {
		t.Fatalf("expected single-pass read (%d), got %d", len(payload), reader.reads)
	}
	mu.Lock()
	if initCount != 1 || len(parts) != 3 || !bytes.Equal(assembled, payload) {
		mu.Unlock()
		t.Fatalf("unexpected multipart state: init=%d parts=%d", initCount, len(parts))
	}
	failPartNum = 2
	parts = make(map[int][]byte)
	mu.Unlock()

	if _, err := store.Put(context.Background(), "frames/fail.exr", bytes.NewReader(payload), nil); err == nil {
		t.Fatal("expected part 2 failure to return error")
	}
	mu.Lock()
	gotAborts := abortCount
	mu.Unlock()
	if gotAborts != 1 {
		t.Fatalf("expected 1 AbortMultipartUpload call, got %d", gotAborts)
	}
}

func TestGDriveFS_OpenRetries403And429FullJitter(t *testing.T) {
	baseG := runtime.NumGoroutine()
	defer testutil.VerifyNoGoroutineLeaks(t, baseG)

	var downloadCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/drive/v3/files" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"files":[{"id":"file-1","name":"frame.exr","mimeType":"application/octet-stream","size":"11"}]}`))
			return
		}
		if r.URL.Path == "/drive/v3/files/file-1" && r.URL.Query().Get("alt") == "media" {
			switch downloadCalls.Add(1) {
			case 1:
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(`{"error":{"errors":[{"reason":"userRateLimitExceeded"}]}}`))
			case 2:
				w.WriteHeader(http.StatusTooManyRequests)
				_, _ = w.Write([]byte(`rate limited`))
			default:
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("hello-drive"))
			}
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	gd, err := NewGDrive(GDriveConfig{
		HTTPClient:        srv.Client(),
		TokenSource:       StaticToken("tok-1"),
		BaseURL:           srv.URL,
		RetryInitialDelay: time.Millisecond,
		RetryMaxDelay:     5 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewGDrive: %v", err)
	}
	rc, _, err := gd.Open(context.Background(), "frame.exr")
	if err != nil {
		t.Fatalf("GDrive Open should recover from 403/429: %v", err)
	}
	got, _ := io.ReadAll(rc)
	_ = rc.Close()
	if string(got) != "hello-drive" || downloadCalls.Load() != 3 {
		t.Fatalf("got=%q calls=%d", got, downloadCalls.Load())
	}
}

type rotatingTokenSource struct {
	mu      sync.Mutex
	tokens  []string
	idx     int
	invalid bool
}

func (r *rotatingTokenSource) Token(_ context.Context) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.invalid && r.idx+1 < len(r.tokens) {
		r.idx++
		r.invalid = false
	}
	return r.tokens[r.idx], nil
}

func (r *rotatingTokenSource) Invalidate() {
	r.mu.Lock()
	r.invalid = true
	r.mu.Unlock()
}

func TestGDriveFS_ResumableChunkRefreshesOn401(t *testing.T) {
	baseG := runtime.NumGoroutine()
	defer testutil.VerifyNoGoroutineLeaks(t, baseG)

	var (
		mu          sync.Mutex
		chunkCalls  int
		uploadedBuf []byte
		srvURL      string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/upload/drive/v3/files":
			w.Header().Set("Location", srvURL+"/upload/session/1")
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodPut && r.URL.Path == "/upload/session/1":
			chunkCalls++
			if chunkCalls == 2 && r.Header.Get("Authorization") == "Bearer tok-old" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			b, _ := io.ReadAll(r.Body)
			uploadedBuf = append(uploadedBuf, b...)
			if len(uploadedBuf) < 16 {
				w.Header().Set("Range", fmt.Sprintf("bytes=0-%d", len(uploadedBuf)-1))
				w.WriteHeader(308)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"id":"f-resumed","name":"big.bin","size":"16"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	srvURL = srv.URL

	ts := &rotatingTokenSource{tokens: []string{"tok-old", "tok-refreshed"}}
	gd, err := NewGDrive(GDriveConfig{
		HTTPClient:         srv.Client(),
		TokenSource:        ts,
		BaseURL:            srv.URL,
		UploadBaseURL:      srv.URL,
		ResumableChunkSize: 8,
		RetryInitialDelay:  time.Millisecond,
		RetryMaxDelay:      5 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewGDrive: %v", err)
	}
	payload := []byte("0123456789abcdef")
	res, err := gd.putResumable(context.Background(), "root", "", "big.bin", mimeOctetStream, bytes.NewReader(payload), int64(len(payload)))
	if err != nil || res.ID != "f-resumed" {
		t.Fatalf("putResumable err=%v res=%+v", err, res)
	}
}

func TestFileURI_RejectsHostAuthorityInjectionAndRedactsErrors(t *testing.T) {
	baseG := runtime.NumGoroutine()
	defer testutil.VerifyNoGoroutineLeaks(t, baseG)

	if _, err := OpenURI(context.Background(), "file://etc/passwd"); !errors.Is(err, ErrInvalidPath) {
		t.Fatalf("OpenURI(file://etc/passwd) err = %v, want ErrInvalidPath", err)
	}
	if _, _, err := ParentURI("file://etc/passwd"); !errors.Is(err, ErrInvalidPath) {
		t.Fatalf("ParentURI(file://etc/passwd) err = %v, want ErrInvalidPath", err)
	}
	missingDir := filepath.Join(t.TempDir(), "must-not-create")
	if _, err := OpenURI(context.Background(), "file://"+missingDir, WithReadOnly()); !errors.Is(err, ErrNotFound) {
		t.Fatalf("OpenURI read-only err = %v, want ErrNotFound", err)
	}
	if _, statErr := os.Stat(missingDir); !os.IsNotExist(statErr) {
		t.Fatalf("read-only OpenURI created %q", missingDir)
	}

	client := &http.Client{Transport: failingRoundTripper{}}
	store, err := NewHTTP("https://user:pass@storage.example.com/bucket", client)
	if err != nil {
		t.Fatalf("NewHTTP: %v", err)
	}
	_, _, openErr := store.Open(context.Background(), "scene/f001.exr")
	if openErr == nil || strings.Contains(openErr.Error(), "topsecret999") || strings.Contains(openErr.Error(), "user:pass") {
		t.Fatalf("unexpected HTTP error redaction result: %v", openErr)
	}
}

type failingRoundTripper struct{}

func (failingRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	return nil, &url.Error{
		Op:  req.Method,
		URL: req.URL.String() + "?X-Amz-Signature=topsecret999",
		Err: errors.New("connection refused"),
	}
}
