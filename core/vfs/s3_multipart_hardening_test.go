package vfs

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

type zeroNilThenRestReader struct {
	first      []byte
	second     []byte
	sentFirst  bool
	sentZero   bool
	sentSecond bool
}

func (r *zeroNilThenRestReader) Read(p []byte) (int, error) {
	if !r.sentFirst {
		n := copy(p, r.first)
		r.first = r.first[n:]
		if len(r.first) == 0 {
			r.sentFirst = true
		}
		return n, nil
	}
	if !r.sentZero {
		r.sentZero = true
		return 0, nil
	}
	if !r.sentSecond {
		n := copy(p, r.second)
		r.second = r.second[n:]
		if len(r.second) == 0 {
			r.sentSecond = true
		}
		return n, nil
	}
	return 0, io.EOF
}

func TestS3PutMultipartHandlesZeroNilReadWithoutTruncation(t *testing.T) {
	var (
		mu       sync.Mutex
		uploaded = make(map[string][]byte)
		aborted  bool
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodPost && r.URL.Query().Has("uploads"):
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`<InitiateMultipartUploadResult><UploadId>up-1</UploadId></InitiateMultipartUploadResult>`))
		case r.Method == http.MethodPut && r.URL.Query().Get("uploadId") == "up-1":
			body, _ := io.ReadAll(r.Body)
			uploaded[r.URL.Query().Get("partNumber")] = body
			w.Header().Set("ETag", `"etag-`+r.URL.Query().Get("partNumber")+`"`)
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodPost && r.URL.Query().Get("uploadId") == "up-1":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`<CompleteMultipartUploadResult><ETag>"final-etag"</ETag></CompleteMultipartUploadResult>`))
		case r.Method == http.MethodDelete && r.URL.Query().Get("uploadId") == "up-1":
			aborted = true
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer srv.Close()

	s3fs, err := NewS3(S3Config{
		Endpoint:           srv.URL,
		Bucket:             "test-bucket",
		AccessKeyID:        "ak",
		SecretAccessKey:    "sk",
		PathStyle:          true,
		HTTPClient:         srv.Client(),
		MultipartThreshold: 16,
		MultipartPartSize:  16,
	})
	if err != nil {
		t.Fatalf("NewS3: %v", err)
	}

	part1 := bytes.Repeat([]byte("A"), 16)
	part2 := bytes.Repeat([]byte("B"), 10)
	info, err := s3fs.Put(context.Background(), "scene.exr", &zeroNilThenRestReader{
		first:  append([]byte(nil), part1...),
		second: append([]byte(nil), part2...),
	}, nil)
	if err != nil {
		t.Fatalf("Put failed: %v", err)
	}
	if aborted {
		t.Fatal("unexpected abort")
	}
	if info.Size != 26 {
		t.Fatalf("expected size 26, got %d", info.Size)
	}
	if !bytes.Equal(uploaded["1"], part1) || !bytes.Equal(uploaded["2"], part2) {
		t.Fatalf("uploaded parts mismatch: got part1=%d part2=%d", len(uploaded["1"]), len(uploaded["2"]))
	}
}

func TestS3CompleteMultipartFailsOn200XMLError(t *testing.T) {
	var aborted bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Query().Has("uploads"):
			_, _ = w.Write([]byte(`<InitiateMultipartUploadResult><UploadId>up-err</UploadId></InitiateMultipartUploadResult>`))
		case r.Method == http.MethodPut && r.URL.Query().Get("uploadId") == "up-err":
			w.Header().Set("ETag", `"p1"`)
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodPost && r.URL.Query().Get("uploadId") == "up-err":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`<Error><Code>InternalError</Code><Message>assembly failed</Message></Error>`))
		case r.Method == http.MethodDelete && r.URL.Query().Get("uploadId") == "up-err":
			aborted = true
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	defer srv.Close()

	s3fs, err := NewS3(S3Config{
		Endpoint:           srv.URL,
		Bucket:             "test-bucket",
		AccessKeyID:        "ak",
		SecretAccessKey:    "sk",
		PathStyle:          true,
		HTTPClient:         srv.Client(),
		MultipartThreshold: 8,
		MultipartPartSize:  8,
	})
	if err != nil {
		t.Fatalf("NewS3: %v", err)
	}

	_, err = s3fs.Put(context.Background(), "broken.exr", bytes.NewReader(bytes.Repeat([]byte("X"), 12)), nil)
	if err == nil || !strings.Contains(err.Error(), "InternalError") {
		t.Fatalf("expected InternalError from 200 XML error body, got: %v", err)
	}
	if !aborted {
		t.Fatal("expected AbortMultipartUpload to run on 200 XML Error")
	}
}

func TestRedactURLParseFallbackStripsUserinfo(t *testing.T) {
	got := RedactURL("https://alice:supersecret@example.com:badport/path?X-Amz-Signature=deadbeef#frag")
	if strings.Contains(got, "supersecret") || strings.Contains(got, "alice") || strings.Contains(got, "deadbeef") {
		t.Fatalf("RedactURL leaked credentials or query: %q", got)
	}
	if !strings.HasPrefix(got, "https://example.com:badport/path") {
		t.Fatalf("unexpected RedactURL result: %q", got)
	}
}
