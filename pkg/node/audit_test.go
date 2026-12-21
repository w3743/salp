package node

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestAuditRedactionNilAuthAndRotationWindow(t *testing.T) {
	// nil auth returns empty JSON array instead of panicking.
	nilNode := &Node{}
	rr := httptest.NewRecorder()
	nilNode.handleAudit(rr, httptest.NewRequest(http.MethodGet, "/api/audit", nil))
	if rr.Code != http.StatusOK || strings.TrimSpace(rr.Body.String()) != "[]" {
		t.Fatalf("expected 200 [], got code=%d body=%s", rr.Code, rr.Body.String())
	}

	dir := t.TempDir()
	d := &Node{auth: &agentAuth{dir: dir}}

	// Query strings, CAS hashes, and chunk hashes must be redacted.
	d.auditEvent(grant{Name: "cli"}, "read", "GET", "/api/cas/deadbeef?token=secret", 200, 3*time.Millisecond)
	d.auditEvent(grant{Name: "cli"}, "write", "PUT", "/api/chunks/cafebabe?sig=priv", 201, 5*time.Millisecond)
	for i := 0; i < 52; i++ {
		d.auditEvent(grant{Name: "op"}, "write", "POST", "/api/pairing/approve?sas=123456", 200, time.Millisecond)
	}

	rr = httptest.NewRecorder()
	d.handleAudit(rr, httptest.NewRequest(http.MethodGet, "/api/audit", nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d body=%s", rr.Code, rr.Body.String())
	}
	raw := rr.Body.String()
	for _, secret := range []string{"secret", "priv", "123456", "deadbeef", "cafebabe"} {
		if strings.Contains(raw, secret) {
			t.Fatalf("audit log leaked sensitive value %q: %s", secret, raw)
		}
	}
	var recs []auditRecord
	if err := json.Unmarshal(rr.Body.Bytes(), &recs); err != nil {
		t.Fatalf("decode audit: %v", err)
	}
	if len(recs) != 50 {
		t.Fatalf("expected capped 50 audit records, got %d", len(recs))
	}
}
