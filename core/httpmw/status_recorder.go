package httpmw

import "net/http"

// StatusRecorder wraps http.ResponseWriter to capture the final HTTP status code
// and bytes written while properly handling 1xx informational responses (such as
// 100 Continue or 103 Early Hints) without prematurely committing status/wroteHeader.
type StatusRecorder struct {
	http.ResponseWriter
	StatusCode   int
	BytesWritten int
	WroteHeader  bool
	sent1xx      bool
}

// NewStatusRecorder constructs a StatusRecorder defaulting to 200 OK.
func NewStatusRecorder(w http.ResponseWriter) *StatusRecorder {
	return &StatusRecorder{
		ResponseWriter: w,
		StatusCode:     http.StatusOK,
	}
}

// WriteHeader forwards code while preserving 1xx informational semantics.
func (w *StatusRecorder) WriteHeader(code int) {
	if w.WroteHeader {
		return
	}
	if code >= 100 && code <= 199 && code != http.StatusSwitchingProtocols {
		w.sent1xx = true
		w.ResponseWriter.WriteHeader(code)
		return
	}
	w.sent1xx = false
	w.StatusCode = code
	w.WroteHeader = true
	w.ResponseWriter.WriteHeader(code)
}

// Write commits 200 OK if no final header was written yet and tracks bytes written.
func (w *StatusRecorder) Write(p []byte) (int, error) {
	if !w.WroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	n, err := w.ResponseWriter.Write(p)
	w.BytesWritten += n
	return n, err
}

// Flush forwards flushing to the underlying http.Flusher if implemented.
func (w *StatusRecorder) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		if !w.sent1xx {
			w.WroteHeader = true
		}
		f.Flush()
	}
}

// Unwrap exposes the underlying http.ResponseWriter for http.ResponseController.
func (w *StatusRecorder) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}
