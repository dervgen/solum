package skillpack

import (
	"archive/zip"
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSkillpackMarkdownZipAndDeterminism(t *testing.T) {
	if err := ValidateSkillName("valid-skill-1"); err != nil {
		t.Fatalf("expected valid name: %v", err)
	}
	for _, bad := range []string{"", "UpperCase", "-leading", "trailing-", "double--hyphen", "bad_underscore"} {
		if err := ValidateSkillName(bad); err == nil {
			t.Errorf("expected ValidateSkillName(%q) to fail", bad)
		}
	}

	spec := Spec{
		SkillName:   "demo-mcp-skill",
		Title:       "Demo MCP",
		MCPEndpoint: "https://example.com/mcp",
		ConsoleURL:  "https://example.com/console/",
		Invariants:  []string{"Always inspect before mutating."},
		Commands:    []CommandEntry{{Command: "/demo", Description: "Inspect catalog"}},
		ReferenceFiles: map[string]string{
			"references/guide.md": "# Guide\n",
		},
	}

	md, err := BuildMarkdown(spec)
	if err != nil {
		t.Fatalf("BuildMarkdown: %v", err)
	}
	if !strings.Contains(md, "name: demo-mcp-skill") || !strings.Contains(md, "| `/demo` | Inspect catalog |") {
		t.Fatalf("unexpected markdown:\n%s", md)
	}

	z1, fname1, err := BuildZip(spec)
	if err != nil {
		t.Fatalf("BuildZip 1: %v", err)
	}
	z2, fname2, err := BuildZip(spec)
	if err != nil {
		t.Fatalf("BuildZip 2: %v", err)
	}
	if fname1 != "demo-mcp-skill.zip" || fname2 != fname1 || !bytes.Equal(z1, z2) {
		t.Fatalf("expected deterministic zip bytes and filename")
	}

	zr, err := zip.NewReader(bytes.NewReader(z1), int64(len(z1)))
	if err != nil {
		t.Fatalf("open zip: %v", err)
	}
	if len(zr.File) != 2 {
		t.Fatalf("expected 2 entries in zip, got %d", len(zr.File))
	}

	rec := httptest.NewRecorder()
	NewZipHandler(spec).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/skill.zip", http.NoBody))
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "application/zip" {
		t.Fatalf("unexpected zip handler response: code=%d ct=%q", rec.Code, rec.Header().Get("Content-Type"))
	}
}
