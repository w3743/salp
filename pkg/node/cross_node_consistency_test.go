package node

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/w3743/salp/pkg/transport"
	"github.com/w3743/salp/pkg/transport/easytier"
)

// TestCrossNodeConsistencyRegression asserts the audit's consistency
// requirement over real sockets: roster membership converges between nodes on
// the shared fabric, an account created on one node recovers on another with
// the same identity, and a device revocation propagates to the peer and is
// persisted there (the #115 pattern as a regression).
func TestCrossNodeConsistencyRegression(t *testing.T) {
	mode := os.Getenv("SALP_TEST_LIVE_ONBOARDING")
	if mode != "lan" && mode != "loopback" {
		t.Skip("set SALP_TEST_LIVE_ONBOARDING=loopback or lan for real socket integration")
	}
	oldBackend := sharedFabricBackend
	sharedFabricBackend = func() transport.OverlayBackend {
		return relayOnlyFabric{easytier.NewAdapter()}
	}
	t.Cleanup(func() { sharedFabricBackend = oldBackend })
	// Bare IPs default to the gossip port (8810); the LAN beacon port 17913
	// is UDP and never answers a TCP gossip dial.
	t.Setenv("SALP_PUBLIC_GROUP_SEEDS", "100.64.71.1,100.64.71.2,100.64.71.3")
	// Mirror the shared-fabric harness address selection: lan mode dials the
	// seed's global-unicast interface address (easytier binds there, not to
	// 0.0.0.0 on Linux), loopback mode uses 127.0.0.1 with the test flag.
	var seedAddress string
	addrs, _ := net.InterfaceAddrs()
	for _, addr := range addrs {
		if pf, err := netip.ParsePrefix(addr.String()); err == nil && pf.Addr().Is4() && pf.Addr().IsGlobalUnicast() {
			seedAddress = netip.AddrPortFrom(pf.Addr(), 11010).String()
			break
		}
	}
	if mode == "loopback" {
		allowLoopbackTest(t)
		seedAddress = "127.0.0.1:11010"
	} else if seedAddress == "" {
		t.Fatal("no bootstrap address")
	}
	seedHost, _, err := net.SplitHostPort(seedAddress)
	if err != nil {
		t.Fatal(err)
	}
	newProfile := func(ip string, isSeed bool) Config {
		cfg := Config{Mode: "desktop", DataDir: t.TempDir(), Role: "leaf", SharedFabricIPv4: ip, SharedFabricListen: isSeed, Listen: "127.0.0.1:0"}
		if !isSeed {
			cfg.Peers = []string{"tcp://" + seedAddress, "tcp://" + net.JoinHostPort(seedHost, "11011")}
		}
		return cfg
	}
	start := func(cfg Config) *Node {
		t.Helper()
		d, err := New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = d.Close(t.Context()) })
		go func() { _ = d.Run(t.Context()) }()
		return d
	}
	seed := start(newProfile("100.64.71.1", true))
	owner := start(newProfile("100.64.71.2", false))
	guest := start(newProfile("100.64.71.3", false))
	_ = seed

	call := func(d *Node, method, path, body string) map[string]any {
		t.Helper()
		var r *http.Request
		if body != "" {
			r = httptest.NewRequest(method, "http://127.0.0.1"+path, bytes.NewReader([]byte(body)))
		} else {
			r = httptest.NewRequest(method, "http://127.0.0.1"+path, nil)
		}
		r.RemoteAddr = "127.0.0.1:10101"
		r.Header.Set("X-Salp-CSRF", d.csrf)
		w := httptest.NewRecorder()
		d.Handler().ServeHTTP(w, r)
		if w.Code != http.StatusOK {
			t.Fatalf("%s %s: %d %s", method, path, w.Code, w.Body.String())
		}
		var out map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return out
	}
	waitFor := func(fn func() bool, timeout time.Duration) bool {
		t.Helper()
		deadline := time.Now().Add(timeout)
		for time.Now().Before(deadline) {
			if fn() {
				return true
			}
			time.Sleep(500 * time.Millisecond)
		}
		return fn()
	}
	peersOf := func(d *Node) []string {
		out := call(d, http.MethodGet, "/api/status", "")
		list, _ := out["public_peers"].([]any)
		var ids []string
		for _, p := range list {
			if m, ok := p.(map[string]any); ok {
				if id, _ := m["peer_id"].(string); id != "" {
					ids = append(ids, id)
				}
			}
		}
		return ids
	}
	// Roster membership converges both directions.
	okRoster := waitFor(func() bool {
		op := peersOf(owner)
		gp := peersOf(guest)
		has := func(ids []string, id string) bool {
			for _, x := range ids {
				if x == id {
					return true
				}
			}
			return false
		}
		return has(op, guest.ident.PeerID) && has(gp, owner.ident.PeerID)
	}, 25*time.Second)
	if !okRoster {
		t.Fatalf("roster did not converge: owner=%v guest=%v", peersOf(owner), peersOf(guest))
	}
	// Account identity is consistent across nodes.
	created := call(owner, http.MethodPost, "/api/account/create", `{"display_name":"consistency","device_name":"owner"}`)
	code, _ := created["recovery_code"].(string)
	if code == "" {
		t.Fatal("no recovery code")
	}
	recovered := call(guest, http.MethodPost, "/api/account/recover", `{"recovery_code":"`+code+`","display_name":"consistency"}`)
	if recovered["account_id"] != created["account_id"] {
		t.Fatalf("account divergence: %v vs %v", recovered["account_id"], created["account_id"])
	}
	// Device cert issue + bind on the guest.
	devCode := call(guest, http.MethodPost, "/api/network/device", "")
	dc, _ := devCode["device_code"].(string)
	payload, err := base64.RawURLEncoding.DecodeString(strings.SplitN(dc, ":", 2)[1])
	if err != nil {
		t.Fatal(err)
	}
	var devPair struct{ Signing string }
	if err := json.Unmarshal(payload, &devPair); err != nil {
		t.Fatal(err)
	}
	issued := call(owner, http.MethodPost, "/api/account/device/issue", `{"device_pubkey":"`+devPair.Signing+`","device_name":"guest","valid_days":365}`)
	certJSON, err := json.Marshal(issued["cert"])
	if err != nil {
		t.Fatal(err)
	}
	call(guest, http.MethodPost, "/api/account/device/bind", string(certJSON))
	// Revocation propagates to the guest and persists there.
	call(owner, http.MethodPost, "/api/account/device/revoke", `{"peer_id":"`+guest.ident.PeerID+`","reason":"consistency"}`)
	okProp := waitFor(func() bool {
		g := call(guest, http.MethodGet, "/api/account", "")
		revs, _ := g["revocations"].([]any)
		synced, _ := g["revocations_synced"].(bool)
		return len(revs) >= 1 && synced
	}, 25*time.Second)
	if !okProp {
		g := call(guest, http.MethodGet, "/api/account", "")
		t.Fatalf("revocation did not propagate: %v", g["revocations"])
	}
	// The revoked device cannot rebind (409), on the peer that received it.
	var r *http.Request
	r = httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/account/device/bind", bytes.NewReader(certJSON))
	r.RemoteAddr = "127.0.0.1:10101"
	r.Header.Set("X-Salp-CSRF", guest.csrf)
	w := httptest.NewRecorder()
	guest.Handler().ServeHTTP(w, r)
	if w.Code != http.StatusConflict {
		t.Fatalf("rebind of revoked device: %d %s", w.Code, w.Body.String())
	}
	_ = context.Background()
}
