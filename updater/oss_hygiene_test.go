package updater

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestOSSProductNeutrality(t *testing.T) {
	// Construct forbidden downstream product identifiers dynamically so this
	// test file itself never embeds literal product strings in the OSS repo.
	const productPrefix = "graft" + "-"
	forbidden := []string{
		productPrefix + "console",
		productPrefix + "agent",
		productPrefix + "server",
		productPrefix + "client",
		productPrefix + "common",
		"som" + "lab",
	}

	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("read updater dir: %v", err)
	}
	checked := 0
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		checked++
		raw, rErr := os.ReadFile(filepath.Clean(name))
		if rErr != nil {
			t.Fatalf("read %s: %v", name, rErr)
		}
		for idx, line := range strings.Split(string(raw), "\n") {
			lower := strings.ToLower(line)
			for _, token := range forbidden {
				if strings.Contains(lower, token) {
					t.Errorf("%s:%d contains product-specific string %q: %s", name, idx+1, token, strings.TrimSpace(line))
				}
			}
		}
	}
	if checked == 0 {
		t.Fatal("expected at least one non-test .go file in updater")
	}
}
