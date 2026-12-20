package node

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestHandleNetworkPathAPI(t *testing.T) {
	n := &Node{
		cfg:              Config{Peers: []string{"relay-a:11010", "relay-b:11010"}},
		fabricListenPort: 11011,
	}

	// Non-GET rejected.
	rr := httptest.NewRecorder()
	n.handleNetworkPath(rr, httptest.NewRequest(http.MethodPost, "/api/network/path", nil))
	if rr.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405, got %d", rr.Code)
	}

	// Initially offline before any successful selection.
	rr = httptest.NewRecorder()
	n.handleNetworkPath(rr, httptest.NewRequest(http.MethodGet, "/api/network/path", nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d body=%s", rr.Code, rr.Body.String())
	}
	var resp struct {
		Mode       PathMode `json:"mode"`
		ActiveAddr string   `json:"active_addr"`
		IsPrimary  bool     `json:"is_primary"`
		ListenPort uint16   `json:"listen_port"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if resp.Mode != PathOffline || resp.ListenPort != 11011 {
		t.Fatalf("unexpected initial path response: %+v", resp)
	}

	// After failover to backup relay, endpoint reports backup relay status.
	sel := n.ensureRelaySelector()
	if _, err := sel.Select(time.Now(), "", false, func(addr string) bool { return addr == "relay-b:11010" }); err != nil {
		t.Fatalf("Select backup: %v", err)
	}
	rr = httptest.NewRecorder()
	n.handleNetworkPath(rr, httptest.NewRequest(http.MethodGet, "/api/network/path", nil))
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode after failover: %v", err)
	}
	if resp.Mode != PathRelay || resp.ActiveAddr != "relay-b:11010" || resp.IsPrimary {
		t.Fatalf("unexpected backup path response: %+v", resp)
	}
}
