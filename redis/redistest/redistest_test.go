package redistest_test

import (
	"strings"
	"testing"

	"github.com/dervgen/solum/redis/redistest"
)

func TestNamespaceKeyFormatting(t *testing.T) {
	t.Parallel()
	ns := redistest.NewNamespace(t, nil, "session")
	if !strings.HasPrefix(ns.Prefix(), "session:") || !strings.HasSuffix(ns.Prefix(), ":") {
		t.Fatalf("unexpected prefix %q", ns.Prefix())
	}
	k := ns.Key(":user:42")
	if k != ns.Prefix()+"user:42" {
		t.Fatalf("unexpected key %q", k)
	}
}
