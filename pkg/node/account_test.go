package node

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/w3743/salp/pkg/identity"
)

func TestNodeAccountMultiDeviceLifecycle(t *testing.T) {
	newTestNode := func(dir string) *Node {
		t.Helper()
		n, err := New(Config{Mode: "desktop", Role: "leaf", DataDir: dir})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = n.Close(t.Context()) })
		return n
	}

	reqJSON := func(n *Node, method, path, body string, wantCode int) map[string]any {
		t.Helper()
		var r *http.Request
		if body != "" {
			r = httptest.NewRequest(method, "http://127.0.0.1"+path, strings.NewReader(body))
		} else {
			r = httptest.NewRequest(method, "http://127.0.0.1"+path, nil)
		}
		r.RemoteAddr = "127.0.0.1:10101"
		r.Header.Set("X-Salp-CSRF", n.csrf)
		w := httptest.NewRecorder()
		n.Handler().ServeHTTP(w, r)
		if w.Code != wantCode {
			t.Fatalf("%s %s: got %d want %d: %s", method, path, w.Code, wantCode, w.Body.String())
		}
		var out map[string]any
		if wantCode == http.StatusOK {
			if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
				t.Fatalf("decode %s: %v", path, err)
			}
		}
		return out
	}

	primaryDir := t.TempDir()
	primary := newTestNode(primaryDir)
	secondary := newTestNode(t.TempDir())

	// Create root account on primary.
	created := reqJSON(primary, http.MethodPost, "/api/account/create", `{"display_name":"Alice","device_name":"Laptop"}`, http.StatusOK)
	accountID, _ := created["account_id"].(string)
	recoveryCode, _ := created["recovery_code"].(string)
	if accountID == "" || !strings.HasPrefix(recoveryCode, "SALP-ACC1-") {
		t.Fatalf("unexpected create response: %+v", created)
	}

	// GET /api/account must never expose seed or recovery_code.
	accStatus := reqJSON(primary, http.MethodGet, "/api/account", "", http.StatusOK)
	if accStatus["has_account"] != true || accStatus["bound"] != true || accStatus["account_id"] != accountID {
		t.Fatalf("unexpected account status: %+v", accStatus)
	}
	if _, leaked := accStatus["seed"]; leaked {
		t.Fatal("GET /api/account leaked seed")
	}
	if _, leaked := accStatus["recovery_code"]; leaked {
		t.Fatal("GET /api/account leaked recovery_code")
	}

	// Issue DeviceCert for secondary device and bind it.
	secStatus := reqJSON(secondary, http.MethodGet, "/api/account", "", http.StatusOK)
	secPub, _ := secStatus["device_pubkey"].(string)
	issued := reqJSON(primary, http.MethodPost, "/api/account/device/issue", `{"device_pubkey":"`+secPub+`","device_name":"Phone","valid_days":30}`, http.StatusOK)
	certRaw, err := json.Marshal(issued["cert"])
	if err != nil {
		t.Fatal(err)
	}

	// Binding someone else's cert on primary must fail.
	reqJSON(primary, http.MethodPost, "/api/account/device/bind", string(certRaw), http.StatusBadRequest)

	// Binding on secondary succeeds and matches primary's account_id.
	reqJSON(secondary, http.MethodPost, "/api/account/device/bind", string(certRaw), http.StatusOK)
	st1 := reqJSON(primary, http.MethodGet, "/api/status", "", http.StatusOK)
	st2 := reqJSON(secondary, http.MethodGet, "/api/status", "", http.StatusOK)
	if st1["account_id"] != accountID || st2["account_id"] != accountID {
		t.Fatalf("account_id mismatch: primary=%v secondary=%v want=%s", st1["account_id"], st2["account_id"], accountID)
	}

	// Revoke secondary device.
	reqJSON(primary, http.MethodPost, "/api/account/device/revoke", `{"peer_id":"`+secondary.ident.PeerID+`","reason":"replaced"}`, http.StatusOK)

	// Restart primary and confirm sealed state persisted.
	if err := primary.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	primary = newTestNode(primaryDir)
	reloaded := reqJSON(primary, http.MethodGet, "/api/account", "", http.StatusOK)
	if reloaded["account_id"] != accountID || reloaded["has_account"] != true {
		t.Fatalf("reloaded account mismatch: %+v", reloaded)
	}
	revs, _ := reloaded["revocations"].([]any)
	if len(revs) != 1 {
		t.Fatalf("expected 1 persisted revocation, got %d", len(revs))
	}

	// Simulate full uninstall/reinstall into a brand new DataDir using recovery code.
	reinstalled := newTestNode(t.TempDir())
	rec := reqJSON(reinstalled, http.MethodPost, "/api/account/recover", `{"recovery_code":"`+recoveryCode+`","display_name":"Alice","device_name":"Fresh PC"}`, http.StatusOK)
	if rec["account_id"] != accountID {
		t.Fatalf("recovered account mismatch: got %v want %s", rec["account_id"], accountID)
	}
}

func TestPublicRosterRejectsUnverifiedAccountID(t *testing.T) {
	now := time.Now()
	acc, err := identity.GenerateAccount("Alice")
	if err != nil {
		t.Fatal(err)
	}
	dev, err := identity.GenerateNodeIdentity()
	if err != nil {
		t.Fatal(err)
	}
	devPub, err := dev.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	cert, err := acc.IssueDeviceCert(devPub, "Desk", 1, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	r := newPublicRoster("self", "100.64.0.1", PublicGroupGossipPort, nil)
	r.merge(now,
		publicPeerEntry{PeerID: "spoofed", FabricIPv4: "100.64.0.2", AccountID: "fake-account", SeenAt: now.Unix()},
		publicPeerEntry{PeerID: dev.PeerID, FabricIPv4: "100.64.0.3", AccountID: acc.AccountID, DeviceCert: cert, SeenAt: now.Unix()},
	)
	if got := r.peers["spoofed"].AccountID; got != "" {
		t.Fatalf("expected unverified account_id to be dropped, got %q", got)
	}
	if got := r.peers[dev.PeerID].AccountID; got != acc.AccountID {
		t.Fatalf("expected verified account_id %q, got %q", acc.AccountID, got)
	}
}

func TestNodeAccountRecoverConflictGuard(t *testing.T) {
	n, err := New(Config{Mode: "desktop", Role: "leaf", DataDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = n.Close(t.Context()) })
	post := func(body string, wantCode int) map[string]any {
		t.Helper()
		r := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/account/create", strings.NewReader(body))
		r.RemoteAddr = "127.0.0.1:10101"
		r.Header.Set("X-Salp-CSRF", n.csrf)
		w := httptest.NewRecorder()
		n.Handler().ServeHTTP(w, r)
		if w.Code != wantCode {
			t.Fatalf("create: got %d want %d: %s", w.Code, wantCode, w.Body.String())
		}
		var out map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return out
	}
	created := post(`{"display_name":"first"}`, http.StatusOK)
	rec := func(body string, wantCode int) {
		t.Helper()
		r := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/account/recover", strings.NewReader(body))
		r.RemoteAddr = "127.0.0.1:10101"
		r.Header.Set("X-Salp-CSRF", n.csrf)
		w := httptest.NewRecorder()
		n.Handler().ServeHTTP(w, r)
		if w.Code != wantCode {
			t.Fatalf("recover: got %d want %d: %s", w.Code, wantCode, w.Body.String())
		}
	}
	code, _ := created["recovery_code"].(string)
	rec(`{"recovery_code":"`+code+`","display_name":"again"}`, http.StatusConflict)
	rec(`{"recovery_code":"`+code+`","display_name":"again","replace":true}`, http.StatusOK)
	// After recovery an account is loaded again: create conflicts.
	post(`{"display_name":"first"}`, http.StatusConflict)
}

func TestIdentityHintPrefersLoadedAccount(t *testing.T) {
	s := &accountStore{
		account:    &identity.AccountIdentity{AccountID: "acct-1", DisplayName: "dn"},
		deviceCert: &identity.DeviceCert{AccountID: "cert-acct", DeviceName: "dev"},
	}
	id, name, cert := s.identityHint()
	if id != "acct-1" || name != "dev" || cert == nil {
		t.Fatalf("hint = (%q,%q,%v)", id, name, cert)
	}
	s2 := &accountStore{deviceCert: &identity.DeviceCert{AccountID: "c2", DeviceName: "d2"}}
	id2, name2, _ := s2.identityHint()
	if id2 != "c2" || name2 != "d2" {
		t.Fatalf("cert-only hint = (%q,%q)", id2, name2)
	}
}
