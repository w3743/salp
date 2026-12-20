package node

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestHandleNetworkCertStatusAPI(t *testing.T) {
	// Non-GET rejected.
	n := &Node{}
	rr := httptest.NewRecorder()
	n.handleNetworkCertStatus(rr, httptest.NewRequest(http.MethodPost, "/api/network/cert", nil))
	if rr.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405, got %d", rr.Code)
	}

	// Not joined returns joined=false.
	rr = httptest.NewRecorder()
	n.handleNetworkCertStatus(rr, httptest.NewRequest(http.MethodGet, "/api/network/cert", nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d body=%s", rr.Code, rr.Body.String())
	}
	var unjoined struct {
		Joined bool `json:"joined"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &unjoined); err != nil || unjoined.Joined {
		t.Fatalf("expected joined=false, err=%v body=%s", err, rr.Body.String())
	}

	// Member cert expiring in 3 days reports needs_renewal=true and is_owner=false.
	_, rootPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	dev := testDevice(t)
	cert, err := signedAdmission("salp-0123456789abcdef0123456789abcdef", dev.SignPublic, rootPriv, 3*24*time.Hour, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	n.privateNet = &privateNetwork{
		ID:        "salp-0123456789abcdef0123456789abcdef",
		Admission: cert,
	}
	rr = httptest.NewRecorder()
	n.handleNetworkCertStatus(rr, httptest.NewRequest(http.MethodGet, "/api/network/cert", nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d body=%s", rr.Code, rr.Body.String())
	}
	var resp struct {
		Joined           bool   `json:"joined"`
		NetworkID        string `json:"network_id"`
		IsOwner          bool   `json:"is_owner"`
		NeedsRenewal     bool   `json:"needs_renewal"`
		RemainingSeconds int64  `json:"remaining_seconds"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode cert status: %v", err)
	}
	if !resp.Joined || resp.IsOwner || !resp.NeedsRenewal || resp.RemainingSeconds <= 0 {
		t.Fatalf("unexpected cert status response: %+v", resp)
	}
}
