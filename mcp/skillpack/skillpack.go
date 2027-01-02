// Package skillpack generates deterministic Web Agent SKILL.md and .zip
// packages from a caller-supplied business-neutral Spec.
package skillpack

import (
	"archive/zip"
	"bytes"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	// DefaultMaxTools is the default active MCP tool ceiling advertised in skill packs.
	DefaultMaxTools = 64
	// DefaultMaxSchemaTokens is the default schema token budget advertised in skill packs.
	DefaultMaxSchemaTokens = 12000

	maxSkillNameLen = 64
)

var (
	// ErrInvalidSkillName indicates a skill name violating SKILL.md frontmatter naming rules.
	ErrInvalidSkillName = errors.New("skillpack: invalid skill name (expected 1-64 lowercase letters/digits separated by single hyphens)")

	deterministicZipModTime = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
)

// CommandEntry describes one slash command or workflow row in a generated SKILL.md table.
type CommandEntry struct {
	Command     string
	Description string
}

// Spec configures a business-neutral exported Web Agent SKILL.md / ZIP package.
type Spec struct {
	ReferenceFiles  map[string]string
	SkillName       string
	Title           string
	Description     string
	MCPEndpoint     string
	ConsoleURL      string
	Invariants      []string
	Commands        []CommandEntry
	MaxTools        int
	MaxSchemaTokens int
}

// ValidateSkillName checks SKILL.md frontmatter naming rules.
func ValidateSkillName(name string) error {
	if name == "" || len(name) > maxSkillNameLen {
		return ErrInvalidSkillName
	}
	prevHyphen := false
	for i := range len(name) {
		c := name[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') {
			prevHyphen = false
			continue
		}
		if c == '-' {
			if i == 0 || i == len(name)-1 || prevHyphen {
				return ErrInvalidSkillName
			}
			prevHyphen = true
			continue
		}
		return ErrInvalidSkillName
	}
	return nil
}

func (s Spec) effectiveName() (string, error) {
	name := strings.TrimSpace(s.SkillName)
	if name == "" {
		name = "mcp-skill"
	}
	if err := ValidateSkillName(name); err != nil {
		return "", err
	}
	return name, nil
}

// BuildServerInstructions renders compact MCP initialize instructions for a server.
func BuildServerInstructions(serverName, resourceURI string) string {
	name := strings.TrimSpace(serverName)
	if name == "" {
		name = "solum-mcp"
	}
	uri := strings.TrimSpace(resourceURI)
	if uri == "" {
		return fmt.Sprintf("Connected to %s (MCP Streamable HTTP). Call tools/list to discover available tools.", name)
	}
	return fmt.Sprintf("Connected to %s (%s, MCP Streamable HTTP). Call tools/list to discover available tools.", name, uri)
}

// BuildMarkdown renders a deterministic SKILL.md document from spec.
func BuildMarkdown(spec Spec) (string, error) {
	name, err := spec.effectiveName()
	if err != nil {
		return "", err
	}
	title := strings.TrimSpace(spec.Title)
	if title == "" {
		title = name
	}
	ep := strings.TrimSpace(spec.MCPEndpoint)
	desc := strings.TrimSpace(spec.Description)
	if desc == "" {
		if ep != "" {
			desc = fmt.Sprintf("Operate the %s MCP gateway (%s).", title, ep)
		} else {
			desc = fmt.Sprintf("Operate the %s MCP gateway.", title)
		}
	}
	maxTools := spec.MaxTools
	if maxTools <= 0 {
		maxTools = DefaultMaxTools
	}
	maxTokens := spec.MaxSchemaTokens
	if maxTokens <= 0 {
		maxTokens = DefaultMaxSchemaTokens
	}

	var b strings.Builder
	b.WriteString("---\n")
	b.WriteString("name: " + name + "\n")
	b.WriteString("description: " + strconv.Quote(desc) + "\n")
	b.WriteString("---\n\n")
	b.WriteString("# " + title + "\n\n")
	if ep != "" {
		b.WriteString("Gateway endpoint: `" + ep + "`  \n")
	}
	if consoleURL := strings.TrimSpace(spec.ConsoleURL); consoleURL != "" {
		b.WriteString("Web Console: `" + consoleURL + "`\n")
	}
	b.WriteString("\n## Core Invariants\n\n")
	fmt.Fprintf(&b, "- **Tool budget**: `<= %d` active tools / `<= %d` schema tokens.\n", maxTools, maxTokens)
	for _, inv := range spec.Invariants {
		if trimmed := strings.TrimSpace(inv); trimmed != "" {
			b.WriteString("- " + trimmed + "\n")
		}
	}
	if len(spec.Commands) > 0 {
		b.WriteString("\n## Commands\n\n")
		b.WriteString("| Command | Action |\n")
		b.WriteString("|---|---|\n")
		for _, c := range spec.Commands {
			b.WriteString("| `" + c.Command + "` | " + c.Description + " |\n")
		}
	}
	if len(spec.ReferenceFiles) > 0 {
		b.WriteString("\n## Reference Docs\n\n")
		keys := make([]string, 0, len(spec.ReferenceFiles))
		for k := range spec.ReferenceFiles {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			b.WriteString("- `" + k + "`\n")
		}
	}
	return b.String(), nil
}

// BuildZip produces a deterministic .zip package containing SKILL.md and any reference files.
func BuildZip(spec Spec) ([]byte, string, error) {
	name, err := spec.effectiveName()
	if err != nil {
		return nil, "", err
	}
	skillMD, err := BuildMarkdown(spec)
	if err != nil {
		return nil, "", err
	}
	files := make(map[string]string, len(spec.ReferenceFiles)+1)
	files[name+"/SKILL.md"] = skillMD
	for rel, content := range spec.ReferenceFiles {
		clean := strings.TrimLeft(strings.ReplaceAll(strings.TrimSpace(rel), "\\", "/"), "/")
		if clean == "" || strings.Contains(clean, "..") {
			continue
		}
		files[name+"/"+clean] = content
	}

	keys := make([]string, 0, len(files))
	for k := range files {
		keys = append(keys, k)
	}
	slices.Sort(keys)

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, k := range keys {
		hdr := &zip.FileHeader{
			Name:     k,
			Method:   zip.Deflate,
			Modified: deterministicZipModTime,
		}
		hdr.SetMode(0o644)
		w, wErr := zw.CreateHeader(hdr)
		if wErr != nil {
			_ = zw.Close() //nolint:errcheck // best-effort cleanup after CreateHeader failure
			return nil, "", fmt.Errorf("create zip entry %s: %w", k, wErr)
		}
		if _, wErr := w.Write([]byte(files[k])); wErr != nil {
			_ = zw.Close() //nolint:errcheck // best-effort cleanup after Write failure
			return nil, "", fmt.Errorf("write zip entry %s: %w", k, wErr)
		}
	}
	if err := zw.Close(); err != nil {
		return nil, "", fmt.Errorf("close skillpack zip: %w", err)
	}
	return buf.Bytes(), name + ".zip", nil
}

// NewMarkdownHandler serves SKILL.md over GET/HEAD.
func NewMarkdownHandler(spec Spec) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		md, err := BuildMarkdown(spec)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodGet {
			_, _ = w.Write([]byte(md))
		}
	})
}

// NewZipHandler serves the deterministic .zip skillpack over GET/HEAD.
func NewZipHandler(spec Spec) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		data, filename, err := BuildZip(spec)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/zip")
		w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", filename))
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodGet {
			_, _ = w.Write(data)
		}
	})
}
