package trace

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"unicode/utf8"
)

func TestPR4aSanitizeHeaderTokenUTF8Boundary(t *testing.T) {
	raw := "abc中文def"
	got := sanitizeHeaderToken(raw, 5)
	if !utf8.ValidString(got) {
		t.Fatalf("truncated header token is invalid UTF-8: %q", got)
	}
	if len(got) > 5 || got != "abc" {
		t.Fatalf("expected rune-boundary truncation \"abc\", got %q", got)
	}
}

func TestAttributionAndTraceContext(t *testing.T) {
	san, dropped := SanitizeAttribution(Attribution{
		ClientSessionID: "conv_01",
		ParentSessionID: "conv_root",
		SubAgentID:      "sa_1",
		SubAgentRole:    "Reviewer",
	}, AttributionHeader)
	if len(dropped) != 0 || san.SubAgentRole != "reviewer" {
		t.Fatalf("unexpected sanitized attribution: %+v dropped=%v", san, dropped)
	}
	ctx := ContextWithAttribution(context.Background(), san)
	got, ok := AttributionFromContext(ctx)
	if !ok || got.ClientSessionID != "conv_01" || got.Source != AttributionHeader {
		t.Fatalf("unexpected context attribution: %+v ok=%v", got, ok)
	}

	req := httptest.NewRequest(http.MethodGet, "/test", http.NoBody)
	_, tc := EnsureTraceContext(req)
	tp := FormatTraceparent(tc.TraceID, tc.SpanID, tc.TraceFlags)
	tid, sid, flags, ok := ParseTraceparent(tp)
	if !ok || tid != tc.TraceID || sid != tc.SpanID || flags != tc.TraceFlags {
		t.Fatalf("roundtrip traceparent failed: %q -> (%q,%q,%q,%v)", tp, tid, sid, flags, ok)
	}
}
