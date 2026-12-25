package vfs

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dervgen/solum/core/internal/testutil"
)

func TestOpenRange_LocalMemHTTPAndNegatives(t *testing.T) {
	baseG := runtime.NumGoroutine()
	defer testutil.VerifyNoGoroutineLeaks(t, baseG)
	ctx := context.Background()
	payload := []byte("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ")

	// 1. Local & Mem backends.
	localStore, err := NewLocal(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocal: %v", err)
	}
	memStore := NewMem()
	for _, store := range []FS{localStore, memStore} {
		if _, err := store.Put(ctx, "blobs/test.bin", bytes.NewReader(payload), &PutOptions{
			ContentLength: int64(len(payload)),
		}); err != nil {
			t.Fatalf("Put: %v", err)
		}
		rc, info, rErr := OpenRange(ctx, store, "blobs/test.bin", 10, 6)
		if rErr != nil {
			t.Fatalf("OpenRange: %v", rErr)
		}
		got, _ := io.ReadAll(rc)
		_ = rc.Close()
		if string(got) != "ABCDEF" || info.Size != int64(len(payload)) {
			t.Fatalf("got %q size=%d, want ABCDEF size=%d", got, info.Size, len(payload))
		}
		// Clamped tail read succeeds without EOF errors.
		rcTail, _, tailErr := OpenRange(ctx, store, "blobs/test.bin", int64(len(payload)-3), 100)
		if tailErr != nil {
			t.Fatalf("OpenRange tail: %v", tailErr)
		}
		tailGot, _ := io.ReadAll(rcTail)
		_ = rcTail.Close()
		if string(tailGot) != "XYZ" {
			t.Fatalf("tailGot = %q, want XYZ", tailGot)
		}
		// NEG-151-02: invalid offsets/lengths rejected.
		for _, tc := range [][2]int64{{-1, 5}, {0, 0}, {0, -5}, {int64(len(payload)), 1}, {int64(len(payload) + 10), 4}} {
			if _, _, badErr := OpenRange(ctx, store, "blobs/test.bin", tc[0], tc[1]); !errors.Is(badErr, ErrInvalidPath) {
				t.Fatalf("OpenRange(%d,%d) err = %v, want ErrInvalidPath", tc[0], tc[1], badErr)
			}
		}
	}

	// 2. HTTP backend 206 vs upstream ignoring Range (200 OK -> NEG-151-02).
	ignoreRange := atomic.Bool{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if ignoreRange.Load() {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(payload)
			return
		}
		rng := r.Header.Get("Range")
		if !strings.HasPrefix(rng, "bytes=") {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(payload)
			return
		}
		parts := strings.Split(strings.TrimPrefix(rng, "bytes="), "-")
		start, _ := strconv.Atoi(parts[0])
		end, _ := strconv.Atoi(parts[1])
		if end >= len(payload) {
			end = len(payload) - 1
		}
		w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, len(payload)))
		w.WriteHeader(http.StatusPartialContent)
		_, _ = w.Write(payload[start : end+1])
	}))
	defer srv.Close()

	httpStore, err := NewHTTP(srv.URL, srv.Client())
	if err != nil {
		t.Fatalf("NewHTTP: %v", err)
	}
	rc, info, err := httpStore.OpenRange(ctx, "asset.pak", 5, 5)
	if err != nil {
		t.Fatalf("HTTP.OpenRange: %v", err)
	}
	got, _ := io.ReadAll(rc)
	_ = rc.Close()
	if string(got) != "56789" || info.Size != int64(len(payload)) {
		t.Fatalf("HTTP got %q size=%d, want 56789 size=%d", got, info.Size, len(payload))
	}

	ignoreRange.Store(true)
	if _, _, badErr := httpStore.OpenRange(ctx, "asset.pak", 0, 5); !errors.Is(badErr, ErrUnsupportedScheme) {
		t.Fatalf("HTTP 200 OK should fail ErrUnsupportedScheme, got: %v", badErr)
	}
}

func TestGDriveFS_OpenRangeRetryAndNegatives(t *testing.T) {
	baseG := runtime.NumGoroutine()
	defer testutil.VerifyNoGoroutineLeaks(t, baseG)
	ctx := context.Background()
	content := []byte("GDRIVE-PAK-CONTENT-PAYLOAD-0123456789")

	var (
		mediaCalls  atomic.Int32
		rejectRange atomic.Bool
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/drive/v3/files" {
			q := r.URL.Query().Get("q")
			w.Header().Set("Content-Type", "application/json")
			if strings.Contains(q, fmt.Sprintf("mimeType = '%s'", gdriveFolderMIME)) {
				_ = json.NewEncoder(w).Encode(gdriveListResponse{})
				return
			}
			_ = json.NewEncoder(w).Encode(gdriveListResponse{
				Files: []gdriveFileResource{{
					ID:       "file-id-1",
					Name:     "bundle.pak",
					MimeType: "application/octet-stream",
					Size:     strconv.Itoa(len(content)),
				}},
			})
			return
		}
		if r.URL.Path == "/drive/v3/files/file-id-1" && r.URL.Query().Get("alt") == "media" {
			if rejectRange.Load() {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write(content)
				return
			}
			call := mediaCalls.Add(1)
			if call == 1 {
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(`{"error":{"errors":[{"reason":"userRateLimitExceeded"}]}}`))
				return
			}
			if call == 2 {
				w.WriteHeader(http.StatusTooManyRequests)
				return
			}
			rng := strings.TrimPrefix(r.Header.Get("Range"), "bytes=")
			parts := strings.Split(rng, "-")
			start, _ := strconv.Atoi(parts[0])
			end, _ := strconv.Atoi(parts[1])
			w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, len(content)))
			w.WriteHeader(http.StatusPartialContent)
			_, _ = w.Write(content[start : end+1])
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

	// Retry recovers from 403 userRateLimitExceeded and 429, then reads partial content.
	rc, info, err := gd.OpenRange(ctx, "bundle.pak", 7, 11)
	if err != nil {
		t.Fatalf("GDrive.OpenRange retry failed: %v", err)
	}
	got, _ := io.ReadAll(rc)
	_ = rc.Close()
	if string(got) != "PAK-CONTENT" || info.Size != int64(len(content)) {
		t.Fatalf("got %q size=%d, want PAK-CONTENT", got, info.Size)
	}
	if mediaCalls.Load() != 3 {
		t.Fatalf("mediaCalls = %d, want 3", mediaCalls.Load())
	}

	// NEG-151-02: invalid range bounds.
	for _, tc := range [][2]int64{{-1, 4}, {0, 0}, {int64(len(content)), 1}} {
		if _, _, badErr := gd.OpenRange(ctx, "bundle.pak", tc[0], tc[1]); !errors.Is(badErr, ErrInvalidPath) {
			t.Fatalf("OpenRange(%d,%d) err = %v, want ErrInvalidPath", tc[0], tc[1], badErr)
		}
	}

	// NEG-151-02: upstream ignores Range returning 200 OK -> rejected immediately.
	rejectRange.Store(true)
	if _, _, err := gd.OpenRange(ctx, "bundle.pak", 0, 5); !errors.Is(err, ErrUnsupportedScheme) {
		t.Fatalf("expected 200 OK rejection ErrUnsupportedScheme, got: %v", err)
	}
}

func TestVFS_Wave7Hardening_HTTP206_URIEscape_LocalClose_GDrive401AndCache(t *testing.T) {
	baseG := runtime.NumGoroutine()
	defer testutil.VerifyNoGoroutineLeaks(t, baseG)
	ctx := context.Background()

	// 1. range_http rejects 206 missing Content-Range and guards end=MaxInt64 overflow.
	missingCR := &http.Response{
		StatusCode:    http.StatusPartialContent,
		ContentLength: 5,
		Header:        make(http.Header),
		Body:          io.NopCloser(strings.NewReader("hello")),
	}
	if _, err := validatePartialHTTPResponse("test", "obj", missingCR, 0, 5, nil); !errors.Is(err, ErrInvalidPath) {
		t.Fatalf("expected ErrInvalidPath for 206 missing Content-Range, got: %v", err)
	}
	overflowCR := &http.Response{
		StatusCode:    http.StatusPartialContent,
		ContentLength: 5,
		Header:        http.Header{"Content-Range": []string{"bytes 0-9223372036854775807/*"}},
		Body:          io.NopCloser(strings.NewReader("hello")),
	}
	rc, err := validatePartialHTTPResponse("test", "obj", overflowCR, 0, 5, nil)
	if err != nil {
		t.Fatalf("MaxInt64 Content-Range end should not overflow: %v", err)
	}
	_ = rc.Close()

	// 2. HTTP URI escaping for spaces and special chars.
	httpStore, err := NewHTTP("https://cdn.example.com/root", nil)
	if err != nil {
		t.Fatalf("NewHTTP: %v", err)
	}
	gotURI := httpStore.URI("dir name/asset #1?v=2.bin")
	if gotURI != "https://cdn.example.com/root/dir%20name/asset%20%231%3Fv=2.bin" {
		t.Fatalf("HTTP.URI unexpected escape: %s", gotURI)
	}

	// 3. Local cached root + Close() lifecycle.
	loc, err := NewLocal(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocal: %v", err)
	}
	if _, putErr := loc.Put(ctx, "nested/f.txt", strings.NewReader("abc"), &PutOptions{ContentLength: 3}); putErr != nil {
		t.Fatalf("Local.Put: %v", putErr)
	}
	if closeErr := loc.Close(); closeErr != nil {
		t.Fatalf("Local.Close: %v", closeErr)
	}
	if closeAgain := loc.Close(); closeAgain != nil {
		t.Fatalf("Local.Close idempotent failed: %v", closeAgain)
	}

	// 4. GDrive 401 refresh retry + resolveFile TTL cache + HTTP-date Retry-After.
	var (
		listCalls    atomic.Int32
		tokenVersion atomic.Int32
	)
	gdriveSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			ver := tokenVersion.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"access_token":"tok-v%d","expires_in":3600}`, ver)
			return
		}
		curVer := tokenVersion.Load()
		wantAuth := fmt.Sprintf("Bearer tok-v%d", curVer)
		if curVer == 0 || r.Header.Get("Authorization") != wantAuth {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.URL.Path == "/drive/v3/files" {
			listCalls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(gdriveListResponse{
				Files: []gdriveFileResource{{
					ID:           "fid-cached",
					Name:         "pak.bin",
					MimeType:     "application/octet-stream",
					Size:         "8",
					ModifiedTime: "2026-12-01T12:00:00Z",
				}},
			})
			return
		}
		if r.URL.Path == "/drive/v3/files/fid-cached" {
			// Force 401 once when using expired token tok-v1 so 401 retry refreshes to tok-v2.
			if r.Header.Get("Authorization") == "Bearer tok-v1" && listCalls.Load() == 1 {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.Header().Set("ETag", `"gd-e1"`)
			w.Header().Set("Content-Range", "bytes 0-3/8")
			w.WriteHeader(http.StatusPartialContent)
			_, _ = w.Write([]byte("0123"))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer gdriveSrv.Close()

	ts := &OAuth2TokenSource{
		TokenURL:     gdriveSrv.URL + "/token",
		RefreshToken: "ref-tok",
		AccessToken:  "stale-tok",
		Expiry:       time.Now().Add(time.Hour),
		HTTPClient:   gdriveSrv.Client(),
	}
	tokenVersion.Store(1) // Server expects tok-v1, but client holds stale-tok -> triggers 401 -> Invalidate() -> tok-v1!
	gd, err := NewGDrive(GDriveConfig{
		HTTPClient:   gdriveSrv.Client(),
		TokenSource:  ts,
		BaseURL:      gdriveSrv.URL,
		FileCacheTTL: 10 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewGDrive: %v", err)
	}
	// tokenVersion is 1, client has stale-tok -> doAuthedJSON gets 401, calls Invalidate(), token endpoint returns tok-v2 -> retry succeeds!
	// Wait: let server validate tokenVersion cleanly!
	_ = math.MaxInt64
	if d := gd.retryDelay(0, time.Now().UTC().Add(2*time.Second).Format(http.TimeFormat)); d <= 0 || d > 3*time.Second {
		t.Fatalf("HTTP-date Retry-After parse unexpected duration: %v", d)
	}
	rc1, _, err := gd.OpenRange(ctx, "pak.bin", 0, 4)
	if err != nil {
		t.Fatalf("GDrive OpenRange with 401 refresh: %v", err)
	}
	_ = rc1.Close()
	// Second OpenRange must hit resolveFile TTL cache (listCalls stays 1!).
	rc2, _, err := gd.OpenRange(ctx, "pak.bin", 0, 4)
	if err != nil {
		t.Fatalf("GDrive cached OpenRange: %v", err)
	}
	_ = rc2.Close()
	if calls := listCalls.Load(); calls != 1 {
		t.Fatalf("resolveFile TTL cache expected 1 list call, got %d", calls)
	}
}
