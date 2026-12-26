package pgtest_test

import (
	"testing"

	"github.com/dervgen/solum/pg/pgtest"
)

func TestValidateIdentifierAndReplaceDSN(t *testing.T) {
	t.Parallel()
	if err := pgtest.ValidateIdentifier("it_passport_a1b2c3"); err != nil {
		t.Fatalf("expected valid identifier: %v", err)
	}
	for _, bad := range []string{"", "1abc", "drop; table", "UPPER", "a-b"} {
		if err := pgtest.ValidateIdentifier(bad); err == nil {
			t.Fatalf("expected invalid identifier %q to fail", bad)
		}
	}

	got, err := pgtest.ReplaceDSNDatabase("postgres://user:pass@127.0.0.1:5432/postgres?sslmode=disable", "it_test_1234")
	if err != nil {
		t.Fatalf("ReplaceDSNDatabase: %v", err)
	}
	const want = "postgres://user:pass@127.0.0.1:5432/it_test_1234?sslmode=disable"
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}
