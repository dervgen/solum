package reconcile

import (
	"errors"
	"strings"
	"testing"
)

func TestFormatPanicError_PreservesErrorChain(t *testing.T) {
	t.Parallel()

	sentinel := errors.New("boom sentinel")
	err := formatPanicError(sentinel)
	if !errors.Is(err, sentinel) {
		t.Fatalf("expected errors.Is(err, sentinel) == true, got %v", err)
	}

	strErr := formatPanicError("plain string panic")
	if !strings.Contains(strErr.Error(), "plain string panic") {
		t.Fatalf("unexpected string panic error: %v", strErr)
	}
}
