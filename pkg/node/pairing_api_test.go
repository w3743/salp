package node

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestPairingHTTPAPI(t *testing.T) {
	n := &Node{}
	ownerPub := testEd25519Pub(t)
	reqPub1 := testEd25519Pub(t)
	reqPub2 := testEd25519Pub(t)

	now := time.Now()
	s1, err := n.ensurePairingManager().Create("peer-1", reqPub1, ownerPub, now)
	if err != nil {
		t.Fatalf("Create s1: %v", err)
	}
	s2, err := n.ensurePairingManager().Create("peer-2", reqPub2, ownerPub, now)
	if err != nil {
		t.Fatalf("Create s2: %v", err)
	}

	// Non-GET on sessions rejected.
	rr := httptest.NewRecorder()
	n.handlePairingSessions(rr, httptest.NewRequest(http.MethodPost, "/api/pairing/sessions", nil))
	if rr.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405, got %d", rr.Code)
	}

	// GET sessions returns 2 sessions and never leaks key/nonce fields.
	rr = httptest.NewRecorder()
	n.handlePairingSessions(rr, httptest.NewRequest(http.MethodGet, "/api/pairing/sessions", nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d body=%s", rr.Code, rr.Body.String())
	}
	bodyStr := rr.Body.String()
	for _, forbidden := range []string{"RequesterPub", "OwnerPub", "Nonce", "requester_pub", "owner_pub", "nonce"} {
		if strings.Contains(bodyStr, forbidden) {
			t.Fatalf("pairing API leaked sensitive field %q: %s", forbidden, bodyStr)
		}
	}

	// Wrong SAS returns 403.
	wrongSAS := "000000"
	if s1.SAS == wrongSAS {
		wrongSAS = "111111"
	}
	payload, _ := json.Marshal(map[string]string{"session_id": s1.ID, "sas": wrongSAS})
	rr = httptest.NewRecorder()
	n.handlePairingDecision(rr, httptest.NewRequest(http.MethodPost, "/api/pairing/approve", bytes.NewReader(payload)))
	if rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on SAS mismatch, got %d", rr.Code)
	}

	// Matching SAS approves once; replay returns 409.
	payload, _ = json.Marshal(map[string]string{"session_id": s1.ID, "sas": s1.SAS})
	rr = httptest.NewRecorder()
	n.handlePairingDecision(rr, httptest.NewRequest(http.MethodPost, "/api/pairing/approve", bytes.NewReader(payload)))
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on approve, got %d body=%s", rr.Code, rr.Body.String())
	}
	rr = httptest.NewRecorder()
	n.handlePairingDecision(rr, httptest.NewRequest(http.MethodPost, "/api/pairing/approve", bytes.NewReader(payload)))
	if rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on replay approve, got %d", rr.Code)
	}

	// Reject s2 succeeds; unknown session returns 404.
	payload, _ = json.Marshal(map[string]string{"session_id": s2.ID})
	rr = httptest.NewRecorder()
	n.handlePairingDecision(rr, httptest.NewRequest(http.MethodPost, "/api/pairing/reject", bytes.NewReader(payload)))
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on reject, got %d body=%s", rr.Code, rr.Body.String())
	}
	payload, _ = json.Marshal(map[string]string{"session_id": "missing"})
	rr = httptest.NewRecorder()
	n.handlePairingDecision(rr, httptest.NewRequest(http.MethodPost, "/api/pairing/cancel", bytes.NewReader(payload)))
	if rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on unknown session, got %d", rr.Code)
	}
}
