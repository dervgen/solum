package httpmw

import (
	"bytes"
	"net/http"
	"testing"
)

type stubResponseWriter struct {
	header  http.Header
	body    bytes.Buffer
	codes   []int
	flushed bool
}

func (s *stubResponseWriter) Header() http.Header {
	if s.header == nil {
		s.header = make(http.Header)
	}
	return s.header
}

func (s *stubResponseWriter) Write(p []byte) (int, error) { return s.body.Write(p) }
func (s *stubResponseWriter) WriteHeader(code int)        { s.codes = append(s.codes, code) }
func (s *stubResponseWriter) Flush()                      { s.flushed = true }

func TestStatusRecorderHandles1xxAndCountsBytes(t *testing.T) {
	rec := &stubResponseWriter{}
	sr := NewStatusRecorder(rec)

	sr.WriteHeader(http.StatusContinue)
	if sr.WroteHeader {
		t.Fatal("1xx informational response must not mark WroteHeader=true")
	}
	sr.WriteHeader(http.StatusCreated)
	sr.WriteHeader(http.StatusInternalServerError) // duplicate ignored
	n, err := sr.Write([]byte("hello"))
	if err != nil || n != 5 {
		t.Fatalf("Write = (%d, %v), want (5, nil)", n, err)
	}
	sr.Flush()

	if !sr.WroteHeader || sr.StatusCode != http.StatusCreated || sr.BytesWritten != 5 || !rec.flushed {
		t.Fatalf("unexpected recorder state: %+v flushed=%v", sr, rec.flushed)
	}
	if sr.Unwrap() != rec {
		t.Fatal("Unwrap must return underlying ResponseWriter")
	}
	if len(rec.codes) != 2 || rec.codes[0] != http.StatusContinue || rec.codes[1] != http.StatusCreated {
		t.Fatalf("unexpected forwarded codes: %v", rec.codes)
	}
}
