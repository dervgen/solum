package auditpg

import "testing"

func TestNewStoreValidation(t *testing.T) {
	if _, err := NewStore(nil, "audit_events", nil); err == nil {
		t.Fatalf("expected error on nil pool")
	}
	if isSafeSQLIdentifier("audit_events; DROP TABLE users") {
		t.Fatalf("expected SQL injection table name rejected")
	}
	if !isSafeSQLIdentifier("control_audit_events") {
		t.Fatalf("expected valid identifier accepted")
	}
}
