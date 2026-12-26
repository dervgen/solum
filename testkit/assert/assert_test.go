package assert_test

import (
	"testing"

	"github.com/dervgen/solum/testkit/assert"
)

func TestCheckResourceLeaks(t *testing.T) {
	t.Parallel()
	before := assert.ParsePromMetrics("go_goroutines 20\nactive_leases 0\n")
	afterClean := assert.ParsePromMetrics("go_goroutines 23\nactive_leases 0\n")
	policy := assert.LeakPolicy{MaxGoroutineDelta: 5, RequiredZeroGauges: []string{"active_leases"}}
	if errs := assert.CheckResourceLeaks(before, afterClean, policy); len(errs) != 0 {
		t.Fatalf("expected clean, got %v", errs)
	}

	afterLeaked := assert.ParsePromMetrics("go_goroutines 40\nactive_leases 2\n")
	errs := assert.CheckResourceLeaks(before, afterLeaked, policy)
	if len(errs) != 2 {
		t.Fatalf("expected 2 leak errors, got %v", errs)
	}

	afterMissing := assert.ParsePromMetrics("go_goroutines 21\n")
	errs = assert.CheckResourceLeaks(before, afterMissing, policy)
	if len(errs) != 1 {
		t.Fatalf("expected 1 fail-closed missing metric error, got %v", errs)
	}
}

func TestTraceContinuity(t *testing.T) {
	t.Parallel()
	hdr, tid := assert.NewTraceparent()
	parsedTID, _, ok := assert.ParseTraceparent(hdr)
	if !ok || parsedTID != tid {
		t.Fatalf("failed to parse generated traceparent %q", hdr)
	}

	hops := []string{"gw", "api", "worker"}
	good := map[string]string{
		"gw":     "00-" + tid + "-1111111111111111-01",
		"api":    "00-" + tid + "-2222222222222222-01",
		"worker": "00-" + tid + "-3333333333333333-01",
	}
	assert.TraceContinuity(t, hops, good)

	bad := map[string]string{
		"gw":     good["gw"],
		"api":    "00-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-2222222222222222-01",
		"worker": good["worker"],
	}
	if errs := assert.CheckTraceContinuity(hops, bad); len(errs) == 0 {
		t.Fatalf("expected trace continuity violation on drifted trace_id")
	}
}

func TestErrorEnvelope(t *testing.T) {
	t.Parallel()
	valid := []byte(`{"error":{"code":"SVC_INVALID","message":"bad input","agent_fix_hint":"check field x"}}`)
	assert.ErrorEnvelope(t, valid, assert.ErrorEnvelopeCheck{
		ExpectedCode:   "SVC_INVALID",
		RequireFixHint: true,
	})

	missingHint := []byte(`{"error":{"code":"SVC_INVALID","message":"bad input"}}`)
	if errs := assert.CheckErrorEnvelope(missingHint, assert.ErrorEnvelopeCheck{RequireFixHint: true}); len(errs) == 0 {
		t.Fatalf("expected missing agent_fix_hint violation")
	}
}
