package vfs

import (
	"bytes"
	"context"
	"crypto/md5"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dervgen/solum/core/internal/testutil"
)

type fakeDriveNode struct {
	id       string
	name     string
	parentID string
	mimeType string
	data     []byte
}

func TestParseRcloneGDriveConfig(t *testing.T) {
	baseG := runtime.NumGoroutine()
	defer testutil.VerifyNoGoroutineLeaks(t, baseG)

	ini := `
[other]
type = s3

[gdrive]
type = drive
client_id = cid-123
client_secret = csec-456
root_folder_id = folder-root-99
token = {"access_token":"ya29.abc","refresh_token":"1//ref","expiry":"2026-12-01T10:00:00Z"}
`
	ts, rootID, err := ParseRcloneGDriveConfig(strings.NewReader(ini), "gdrive")
	if err != nil {
		t.Fatalf("ParseRcloneGDriveConfig: %v", err)
	}
	if rootID != "folder-root-99" {
		t.Fatalf("rootID = %q, want folder-root-99", rootID)
	}
	if ts.ClientID != "cid-123" || ts.RefreshToken != "1//ref" {
		t.Fatalf("unexpected token source: %+v", ts)
	}
}

func TestGDriveFS_MultipartResumableAndRefresh(t *testing.T) {
	baseG := runtime.NumGoroutine()
	defer testutil.VerifyNoGoroutineLeaks(t, baseG)

	var (
		mu             sync.Mutex
		nextID         atomic.Int64
		nodes          = make(map[string]*fakeDriveNode)
		resumableSects = make(map[string]map[string]any)
		refreshCalls   atomic.Int32
	)
	var srvURL string

	extractQueryEq := func(q, key string) string {
		marker := key + " = '"
		idx := strings.Index(q, marker)
		if idx < 0 {
			return ""
		}
		rest := q[idx+len(marker):]
		end := strings.IndexByte(rest, '\'')
		if end < 0 {
			return ""
		}
		return rest[:end]
	}
	extractParent := func(q string) string {
		marker := "' in parents"
		idx := strings.Index(q, marker)
		if idx < 0 {
			return ""
		}
		prefix := q[:idx]
		start := strings.LastIndexByte(prefix, '\'')
		if start < 0 {
			return ""
		}
		return prefix[start+1:]
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" && r.Method == http.MethodPost {
			refreshCalls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"access_token":"fresh-access-tok","expires_in":3600}`))
			return
		}

		if r.Header.Get("Authorization") != "Bearer fresh-access-tok" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}

		mu.Lock()
		defer mu.Unlock()

		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/drive/v3/files":
			q := r.URL.Query().Get("q")
			parent := extractParent(q)
			name := extractQueryEq(q, "name")
			wantFolder := strings.Contains(q, fmt.Sprintf("mimeType = '%s'", gdriveFolderMIME))
			wantFile := strings.Contains(q, fmt.Sprintf("mimeType != '%s'", gdriveFolderMIME))

			var list []gdriveFileResource
			for _, n := range nodes {
				if n.parentID != parent {
					continue
				}
				if name != "" && n.name != name {
					continue
				}
				if wantFolder && n.mimeType != gdriveFolderMIME {
					continue
				}
				if wantFile && n.mimeType == gdriveFolderMIME {
					continue
				}
				list = append(list, gdriveFileResource{
					ID:           n.id,
					Name:         n.name,
					MimeType:     n.mimeType,
					Size:         strconv.Itoa(len(n.data)),
					ModifiedTime: "2026-12-01T12:00:00Z",
				})
			}
			_ = json.NewEncoder(w).Encode(gdriveListResponse{Files: list})

		case r.Method == http.MethodPost && r.URL.Path == "/drive/v3/files":
			var meta struct {
				Name     string   `json:"name"`
				MimeType string   `json:"mimeType"`
				Parents  []string `json:"parents"`
			}
			_ = json.NewDecoder(r.Body).Decode(&meta)
			id := fmt.Sprintf("id-%d", nextID.Add(1))
			nodes[id] = &fakeDriveNode{
				id:       id,
				name:     meta.Name,
				parentID: meta.Parents[0],
				mimeType: meta.MimeType,
			}
			_ = json.NewEncoder(w).Encode(gdriveFileResource{ID: id, Name: meta.Name, MimeType: meta.MimeType})

		case (r.Method == http.MethodPost || r.Method == http.MethodPatch) && strings.HasPrefix(r.URL.Path, "/upload/drive/v3/files"):
			uploadType := r.URL.Query().Get("uploadType")
			existingID := strings.TrimPrefix(r.URL.Path, "/upload/drive/v3/files")
			existingID = strings.TrimPrefix(existingID, "/")

			if uploadType == "resumable" {
				var meta struct {
					Name    string   `json:"name"`
					Parents []string `json:"parents"`
				}
				_ = json.NewDecoder(r.Body).Decode(&meta)
				sessID := fmt.Sprintf("sess-%d", nextID.Add(1))
				parent := "root"
				if len(meta.Parents) > 0 {
					parent = meta.Parents[0]
				}
				resumableSects[sessID] = map[string]any{
					"name":       meta.Name,
					"parent":     parent,
					"existingID": existingID,
					"buf":        &bytes.Buffer{},
				}
				w.Header().Set("Location", srvURL+"/upload/session/"+sessID)
				w.WriteHeader(http.StatusOK)
				return
			}

			_, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
			if err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			mr := multipart.NewReader(r.Body, params["boundary"])
			var meta struct {
				Name    string   `json:"name"`
				Parents []string `json:"parents"`
			}
			var payload []byte
			var mimeType string
			for {
				p, pErr := mr.NextPart()
				if pErr == io.EOF {
					break
				}
				if pErr != nil {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				b, _ := io.ReadAll(p)
				if strings.HasPrefix(p.Header.Get("Content-Type"), "application/json") {
					_ = json.Unmarshal(b, &meta)
				} else {
					payload = b
					mimeType = p.Header.Get("Content-Type")
				}
			}
			if existingID != "" {
				n := nodes[existingID]
				n.data = payload
				_ = json.NewEncoder(w).Encode(gdriveFileResource{ID: n.id, Name: n.name, MimeType: n.mimeType, Size: strconv.Itoa(len(payload))})
				return
			}
			id := fmt.Sprintf("id-%d", nextID.Add(1))
			nodes[id] = &fakeDriveNode{
				id:       id,
				name:     meta.Name,
				parentID: meta.Parents[0],
				mimeType: mimeType,
				data:     payload,
			}
			_ = json.NewEncoder(w).Encode(gdriveFileResource{ID: id, Name: meta.Name, MimeType: mimeType, Size: strconv.Itoa(len(payload))})

		case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/upload/session/"):
			sessID := strings.TrimPrefix(r.URL.Path, "/upload/session/")
			sess := resumableSects[sessID]
			buf, _ := sess["buf"].(*bytes.Buffer)
			chunk, _ := io.ReadAll(r.Body)
			buf.Write(chunk)

			cr := r.Header.Get("Content-Range")
			if strings.HasSuffix(cr, "/*") {
				w.WriteHeader(http.StatusPermanentRedirect)
				return
			}
			id := fmt.Sprintf("id-%d", nextID.Add(1))
			data := append([]byte(nil), buf.Bytes()...)
			name, _ := sess["name"].(string)
			parentID, _ := sess["parent"].(string)
			nodes[id] = &fakeDriveNode{
				id:       id,
				name:     name,
				parentID: parentID,
				mimeType: "application/octet-stream",
				data:     data,
			}
			_ = json.NewEncoder(w).Encode(gdriveFileResource{ID: id, Name: name, MimeType: "application/octet-stream", Size: strconv.Itoa(len(data))})

		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/drive/v3/files/"):
			id := strings.TrimPrefix(r.URL.Path, "/drive/v3/files/")
			n, ok := nodes[id]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_, _ = w.Write(n.data)

		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/drive/v3/files/"):
			id := strings.TrimPrefix(r.URL.Path, "/drive/v3/files/")
			if _, ok := nodes[id]; !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			delete(nodes, id)
			w.WriteHeader(http.StatusNoContent)

		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	srvURL = srv.URL

	ts := &OAuth2TokenSource{
		HTTPClient:   srv.Client(),
		TokenURL:     srv.URL + "/token",
		RefreshToken: "refresh-xyz",
	}
	store, err := OpenURI(
		context.Background(),
		"gdrive://dervgen/work/ryan/render-farm",
		WithGDriveConfig(GDriveConfig{
			HTTPClient:    srv.Client(),
			TokenSource:   ts,
			BaseURL:       srv.URL,
			UploadBaseURL: srv.URL,
			RootFolderID:  "root",
		}),
	)
	if err != nil {
		t.Fatalf("OpenURI gdrive: %v", err)
	}

	ctx := context.Background()
	// Multipart upload + overwrite
	if _, err := store.Put(ctx, "task-1/frame_0001.exr", strings.NewReader("v1"), &PutOptions{ContentLength: 2}); err != nil {
		t.Fatalf("GDrive Put v1: %v", err)
	}
	if _, err := store.Put(ctx, "task-1/frame_0001.exr", strings.NewReader("v2-updated"), &PutOptions{ContentLength: 10}); err != nil {
		t.Fatalf("GDrive Put v2 overwrite: %v", err)
	}
	rc, _, err := store.Open(ctx, "task-1/frame_0001.exr")
	if err != nil {
		t.Fatalf("GDrive Open: %v", err)
	}
	got, _ := io.ReadAll(rc)
	_ = rc.Close()
	if string(got) != "v2-updated" {
		t.Fatalf("GDrive got = %q, want v2-updated", got)
	}

	// Resumable upload (> 8 MiB threshold via unknown length reader)
	bigPayload := bytes.Repeat([]byte("M"), gdriveMultipartThreshold+128)
	if _, err := store.Put(ctx, "task-1/big.bin", bytes.NewReader(bigPayload), &PutOptions{ContentLength: -1}); err != nil {
		t.Fatalf("GDrive Resumable Put: %v", err)
	}
	listed, err := store.List(ctx, "task-1")
	if err != nil {
		t.Fatalf("GDrive List: %v", err)
	}
	if len(listed) != 2 {
		t.Fatalf("GDrive List count = %d, want 2: %+v", len(listed), listed)
	}
	if refreshCalls.Load() != 1 {
		t.Fatalf("expected 1 OAuth2 refresh call, got %d", refreshCalls.Load())
	}
	if gotURI := store.URI("task-1/frame_0001.exr"); gotURI != "gdrive://dervgen/work/ryan/render-farm/task-1/frame_0001.exr" {
		t.Fatalf("GDrive URI = %q", gotURI)
	}
}

func TestGDrive_RetriesOnRateLimitExceeded403(t *testing.T) {
	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		n := attempts.Add(1)
		if n <= 2 {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":{"code":403,"errors":[{"reason":"rateLimitExceeded"}]}}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(gdriveListResponse{Files: []gdriveFileResource{{ID: "f1", Name: "ok.exr", Size: "42"}}})
	}))
	defer srv.Close()

	store, err := NewGDrive(GDriveConfig{
		HTTPClient:    srv.Client(),
		TokenSource:   StaticToken("tok"),
		BaseURL:       srv.URL,
		UploadBaseURL: srv.URL,
		RootFolderID:  "root",
	})
	if err != nil {
		t.Fatalf("NewGDrive: %v", err)
	}
	info, err := store.Stat(context.Background(), "ok.exr")
	if err != nil {
		t.Fatalf("Stat after 403 rateLimitExceeded retries failed: %v", err)
	}
	if info.Size != 42 || attempts.Load() != 3 {
		t.Fatalf("got size=%d attempts=%d, want size=42 attempts=3", info.Size, attempts.Load())
	}
}

func TestGDrive_ResumableChunkRetryAnd308OffsetProbe(t *testing.T) {
	baseG := runtime.NumGoroutine()
	defer testutil.VerifyNoGoroutineLeaks(t, baseG)

	// Force a 2-chunk resumable upload with small chunk size (256 KiB) and
	// inject 403 rateLimitExceeded + 503 with partial byte commit on chunk 1.
	chunkSize := gdriveChunkAlignBytes // 256 KiB
	payload := bytes.Repeat([]byte("A"), chunkSize+4096)
	wantMD5Sum := md5.Sum(payload)
	wantMD5 := hex.EncodeToString(wantMD5Sum[:])
	wantSHA := sha256.Sum256(payload)
	wantSHAHex := hex.EncodeToString(wantSHA[:])

	var (
		mu             sync.Mutex
		received       []byte
		chunk1Failures atomic.Int32
		probeCalls     atomic.Int32
		srvURL         string
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()

		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/drive/v3/files":
			_ = json.NewEncoder(w).Encode(gdriveListResponse{})

		case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/upload/drive/v3/files"):
			w.Header().Set("Location", srvURL+"/upload/session/s1")
			w.WriteHeader(http.StatusOK)

		case r.Method == http.MethodPut && r.URL.Path == "/upload/session/s1":
			cr := r.Header.Get("Content-Range")
			if strings.HasPrefix(cr, "bytes */") {
				probeCalls.Add(1)
				if len(received) > 0 {
					w.Header().Set("Range", fmt.Sprintf("bytes=0-%d", len(received)-1))
				}
				w.WriteHeader(http.StatusPermanentRedirect)
				return
			}
			chunk, _ := io.ReadAll(r.Body)
			if len(received) == 0 && chunk1Failures.Load() == 0 {
				chunk1Failures.Add(1)
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(`{"error":{"code":403,"errors":[{"reason":"rateLimitExceeded"}]}}`))
				return
			}
			if len(received) == 0 && chunk1Failures.Load() == 1 {
				// Simulate partial acceptance of first 1024 bytes before 503 drop.
				chunk1Failures.Add(1)
				received = append(received, chunk[:1024]...)
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = w.Write([]byte(`backendError`))
				return
			}
			received = append(received, chunk...)
			if len(received) < len(payload) {
				w.Header().Set("Range", fmt.Sprintf("bytes=0-%d", len(received)-1))
				w.WriteHeader(http.StatusPermanentRedirect)
				return
			}
			_ = json.NewEncoder(w).Encode(gdriveFileResource{
				ID:          "file-resumable-1",
				Name:        "seg_0001_a01_frames.tar",
				MimeType:    "application/x-tar",
				Size:        strconv.Itoa(len(received)),
				MD5Checksum: wantMD5,
			})

		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	srvURL = srv.URL

	store, err := NewGDrive(GDriveConfig{
		HTTPClient:         srv.Client(),
		TokenSource:        StaticToken("tok"),
		BaseURL:            srv.URL,
		UploadBaseURL:      srv.URL,
		RootFolderID:       "root",
		ResumableChunkSize: chunkSize,
		RetryInitialDelay:  time.Millisecond,
		RetryMaxDelay:      5 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewGDrive: %v", err)
	}

	// Pass ContentLength: -1 (or unknown) with non-seeker to force putResumable.
	info, err := store.Put(context.Background(), "seg_0001_a01_frames.tar", struct{ io.Reader }{bytes.NewReader(payload)}, &PutOptions{
		ContentType:    "application/x-tar",
		ContentLength:  -1,
		VerifyChecksum: true,
	})
	if err != nil {
		t.Fatalf("Put resumable with retries failed: %v", err)
	}
	if !bytes.Equal(received, payload) {
		t.Fatalf("received length=%d, want=%d (content mismatch)", len(received), len(payload))
	}
	if probeCalls.Load() < 2 {
		t.Fatalf("expected >=2 308 offset probe calls, got %d", probeCalls.Load())
	}
	if info.ETag != wantMD5 || info.SHA256 != wantSHAHex {
		t.Fatalf("checksums mismatch: etag=%q sha256=%q", info.ETag, info.SHA256)
	}
}

func TestGDrive_PutMD5MismatchDeletesAndFails(t *testing.T) {
	baseG := runtime.NumGoroutine()
	defer testutil.VerifyNoGoroutineLeaks(t, baseG)

	var deletedID atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/drive/v3/files":
			_ = json.NewEncoder(w).Encode(gdriveListResponse{})
		case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/upload/drive/v3/files"):
			_ = json.NewEncoder(w).Encode(gdriveFileResource{
				ID:          "corrupt-id-77",
				Name:        "bad.mp4",
				Size:        "5",
				MD5Checksum: "00000000000000000000000000000000",
			})
		case r.Method == http.MethodDelete && r.URL.Path == "/drive/v3/files/corrupt-id-77":
			deletedID.Store("corrupt-id-77")
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	store, err := NewGDrive(GDriveConfig{
		HTTPClient:        srv.Client(),
		TokenSource:       StaticToken("tok"),
		BaseURL:           srv.URL,
		UploadBaseURL:     srv.URL,
		RootFolderID:      "root",
		RetryInitialDelay: time.Millisecond,
		RetryMaxDelay:     5 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewGDrive: %v", err)
	}

	_, err = store.Put(context.Background(), "bad.mp4", strings.NewReader("hello"), &PutOptions{ContentLength: 5})
	if !errors.Is(err, ErrChecksumMismatch) {
		t.Fatalf("expected ErrChecksumMismatch, got %v", err)
	}
	if got, _ := deletedID.Load().(string); got != "corrupt-id-77" {
		t.Fatalf("expected corrupted file to be deleted, got %q", got)
	}
}

func TestGDrive_ListPrefixAndDuplicateDedupe(t *testing.T) {
	baseG := runtime.NumGoroutine()
	defer testutil.VerifyNoGoroutineLeaks(t, baseG)

	var listCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/drive/v3/files" {
			q := r.URL.Query().Get("q")
			if strings.Contains(q, fmt.Sprintf("mimeType = '%s'", gdriveFolderMIME)) {
				_ = json.NewEncoder(w).Encode(gdriveListResponse{
					Files: []gdriveFileResource{{ID: "seg-folder", Name: "segments", MimeType: gdriveFolderMIME}},
				})
				return
			}
			listCalls.Add(1)
			_ = json.NewEncoder(w).Encode(gdriveListResponse{
				Files: []gdriveFileResource{
					{ID: "id-old", Name: "seg_0001_a01_manifest.json", Size: "100", ModifiedTime: "2026-12-03T01:00:00Z", MD5Checksum: "oldmd5"},
					{ID: "id-new", Name: "seg_0001_a01_manifest.json", Size: "200", ModifiedTime: "2026-12-03T02:00:00Z", MD5Checksum: "newmd5"},
					{ID: "id-2", Name: "seg_0002_a01_manifest.json", Size: "150", ModifiedTime: "2026-12-03T02:05:00Z", MD5Checksum: "md52"},
					{ID: "id-other", Name: "other_seg_0003.json", Size: "50", ModifiedTime: "2026-12-03T02:06:00Z"},
				},
			})
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	store, err := NewGDrive(GDriveConfig{
		HTTPClient:    srv.Client(),
		TokenSource:   StaticToken("tok"),
		BaseURL:       srv.URL,
		UploadBaseURL: srv.URL,
		RootFolderID:  "root",
	})
	if err != nil {
		t.Fatalf("NewGDrive: %v", err)
	}

	items, err := ListPrefix(context.Background(), store, "segments", "seg_")
	if err != nil {
		t.Fatalf("ListPrefix gdrive: %v", err)
	}
	if len(items) != 2 {
		t.Fatalf("ListPrefix count = %d, want 2: %+v", len(items), items)
	}
	if items[0].Path != "segments/seg_0001_a01_manifest.json" || items[0].Size != 200 || items[0].ETag != "newmd5" {
		t.Fatalf("expected newest duplicate to win, got %+v", items[0])
	}
	if listCalls.Load() != 1 {
		t.Fatalf("expected 1 single-pass list API call, got %d", listCalls.Load())
	}

	// Verify generic fallback ListPrefix on Mem FS.
	memFS, _ := NewMemWithPrefix("proj")
	_, _ = memFS.Put(context.Background(), "segments/seg_0001_manifest.json", strings.NewReader("{}"), nil)
	_, _ = memFS.Put(context.Background(), "segments/other.json", strings.NewReader("{}"), nil)
	_, _ = memFS.Put(context.Background(), "segments/nested/seg_0002_manifest.json", strings.NewReader("{}"), nil)
	memItems, err := ListPrefix(context.Background(), memFS, "segments", "seg_")
	if err != nil {
		t.Fatalf("ListPrefix mem: %v", err)
	}
	if len(memItems) != 1 || memItems[0].Path != "segments/seg_0001_manifest.json" {
		t.Fatalf("unexpected mem ListPrefix items: %+v", memItems)
	}
}

func TestGDrive_OpenURI_BYOClientCredentials(t *testing.T) {
	baseG := runtime.NumGoroutine()
	defer testutil.VerifyNoGoroutineLeaks(t, baseG)

	t.Setenv("VFS_GDRIVE_TOKEN_JSON", `{"access_token":"a","refresh_token":"r","client_id":"public-id","client_secret":"public-sec"}`)
	t.Setenv("VFS_GDRIVE_CLIENT_ID", "byo-client-id")
	t.Setenv("VFS_GDRIVE_CLIENT_SECRET", "byo-client-secret")

	store, err := OpenURI(context.Background(), "gdrive://dervgen/work")
	if err != nil {
		t.Fatalf("OpenURI: %v", err)
	}
	gd, ok := store.(*GDrive)
	if !ok {
		t.Fatalf("expected *GDrive, got %T", store)
	}
	ts, ok := gd.tokenSource.(*OAuth2TokenSource)
	if !ok {
		t.Fatalf("expected *OAuth2TokenSource, got %T", gd.tokenSource)
	}
	if ts.ClientID != "byo-client-id" || ts.ClientSecret != "byo-client-secret" {
		t.Fatalf("BYO creds not applied: %+v", ts)
	}
}

func TestGDrive_ExactChunkMultipleUnknownLengthAndSessionURIValidation(t *testing.T) {
	baseG := runtime.NumGoroutine()
	defer testutil.VerifyNoGoroutineLeaks(t, baseG)

	chunkSize := gdriveChunkAlignBytes
	exactPayload := bytes.Repeat([]byte("Z"), chunkSize)
	var committed []byte
	var finalizeHeader string
	var srvURL string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/drive/v3/files":
			_ = json.NewEncoder(w).Encode(gdriveListResponse{})
		case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/upload/drive/v3/files"):
			w.Header().Set("Location", srvURL+"/upload/session/exact1")
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodPut && r.URL.Path == "/upload/session/exact1":
			cr := r.Header.Get("Content-Range")
			if strings.HasPrefix(cr, "bytes */") {
				finalizeHeader = cr
				_ = json.NewEncoder(w).Encode(gdriveFileResource{ID: "f-exact", Name: "exact.bin", Size: strconv.Itoa(len(committed))})
				return
			}
			body, _ := io.ReadAll(r.Body)
			committed = append(committed, body...)
			w.WriteHeader(http.StatusPermanentRedirect)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	srvURL = srv.URL

	store, err := NewGDrive(GDriveConfig{
		HTTPClient:         srv.Client(),
		TokenSource:        StaticToken("tok"),
		BaseURL:            srv.URL,
		UploadBaseURL:      srv.URL,
		RootFolderID:       "root",
		ResumableChunkSize: chunkSize,
	})
	if err != nil {
		t.Fatalf("NewGDrive: %v", err)
	}
	nonSeekReader := struct{ io.Reader }{bytes.NewReader(exactPayload)}
	info, err := store.Put(context.Background(), "exact.bin", nonSeekReader, &PutOptions{ContentLength: -1})
	if err != nil {
		t.Fatalf("Put exact multiple unknown length: %v", err)
	}
	if info.Size != int64(chunkSize) || finalizeHeader != fmt.Sprintf("bytes */%d", chunkSize) {
		t.Fatalf("unexpected finalize size=%d header=%q", info.Size, finalizeHeader)
	}

	// NEG: untrusted non-HTTPS Location URI must be rejected before sending Bearer chunk PUTs.
	badLocSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			w.Header().Set("Location", "http://evil.example/steal-token")
			w.WriteHeader(http.StatusOK)
			return
		}
		_ = json.NewEncoder(w).Encode(gdriveListResponse{})
	}))
	defer badLocSrv.Close()
	badStore, err := NewGDrive(GDriveConfig{
		HTTPClient:         badLocSrv.Client(),
		TokenSource:        StaticToken("tok"),
		BaseURL:            badLocSrv.URL,
		UploadBaseURL:      badLocSrv.URL,
		RootFolderID:       "root",
		ResumableChunkSize: chunkSize,
	})
	if err != nil {
		t.Fatalf("NewGDrive badStore: %v", err)
	}
	badReader := struct{ io.Reader }{bytes.NewReader(exactPayload)}
	if _, err := badStore.Put(context.Background(), "evil.bin", badReader, &PutOptions{ContentLength: -1}); !errors.Is(err, ErrUnsupportedScheme) {
		t.Fatalf("expected ErrUnsupportedScheme on untrusted Location header, got %v", err)
	}
}
