package node

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/w3743/salp/pkg/identity"
)

func testDevice(t *testing.T) *identity.NodeIdentity {
	t.Helper()
	id, err := identity.GenerateNodeIdentity()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestPrivateInvitationIsBoundToDeviceAndRoot(t *testing.T) {
	owner, guest, other := testDevice(t), testDevice(t), testDevice(t)
	mesh, err := createPrivateNetwork(&Node{ident: owner, cfg: Config{OverlayPort: 8800}}, "Team")
	if err != nil {
		t.Fatal(err)
	}
	dev, err := pairingCode(guest)
	if err != nil {
		t.Fatal(err)
	}
	invite, err := inviteDevice(mesh, dev, "192.168.1.10:11010")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(invite, invitePrefix) || bytes.Contains([]byte(invite), []byte(mesh.Secret)) {
		t.Fatal("invalid invitation encoding")
	}
	got, err := readInvitation(guest, invite, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if got.ID != mesh.ID || got.Secret != mesh.Secret || len(got.Issuer) != 0 {
		t.Fatal("bad guest profile")
	}
	if _, err = readInvitation(other, invite, time.Now()); err == nil {
		t.Fatal("unrelated device accepted invitation")
	}
	if _, err = readInvitation(guest, invite, time.Now().Add(25*time.Hour)); err == nil {
		t.Fatal("expired invitation accepted")
	}
	if _, err = inviteDevice(got, dev, "192.168.1.10:11010"); err == nil {
		t.Fatal("guest could issue invitations")
	}
	if _, err = inviteDevice(mesh, dev, "127.0.0.1:11010"); err == nil {
		t.Fatal("loopback bootstrap accepted")
	}
	raw, err := decodeCode(invite, invitePrefix)
	if err != nil {
		t.Fatal(err)
	}
	raw[len(raw)-1] ^= 1
	if _, err = readInvitation(guest, shortCode(invitePrefix, raw), time.Now()); err == nil {
		t.Fatal("modified invitation accepted")
	}
}

func TestPrivateNetworkConsoleAuthentication(t *testing.T) {
	n, err := New(Config{Mode: "desktop", DataDir: t.TempDir(), Role: "leaf"})
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close(t.Context())
	for _, path := range []string{"/api/network/create", "/api/network/fabric", "/api/network/device", "/api/invite/create", "/api/network/probe", "/api/join"} {
		req := httptest.NewRequest("POST", "http://127.0.0.1"+path, strings.NewReader("{}"))
		req.RemoteAddr = "127.0.0.1:10101"
		w := httptest.NewRecorder()
		n.Handler().ServeHTTP(w, req)
		if w.Code != 401 {
			t.Fatalf("%s: got %d", path, w.Code)
		}
	}
}

// Optional real EasyTier/HTTP integration: opens an inbound TCP listener on
// 11010 and connects peers over this machine's non-loopback IPv4 interface.
func TestPrivateNetworkTwoDesktopProfiles(t *testing.T) {
	mode := os.Getenv("SALP_TEST_LIVE_ONBOARDING")
	if mode != "lan" && mode != "loopback" {
		t.Skip("set SALP_TEST_LIVE_ONBOARDING=loopback or lan for real socket integration")
	}
	seed := "127.0.0.1:11010"
	if mode == "loopback" {
		allowLoopbackTest(t)
	}
	if mode == "lan" {
		seed = localSeed()
		if seed == "" {
			t.Fatal("missing non-loopback IPv4 for LAN integration")
		}
	}
	ownerCfg := Config{Mode: "desktop", DataDir: t.TempDir(), Role: "leaf", OverlayPort: 8800}
	guestCfg := Config{Mode: "desktop", DataDir: t.TempDir(), Role: "leaf", OverlayPort: 8800}
	newNode := func(cfg Config) *Node {
		n, err := New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = n.Close(t.Context()) })
		return n
	}
	owner, guest := newNode(ownerCfg), newNode(guestCfg)
	request := func(n *Node, method, path string, data any, want int) map[string]any {
		t.Helper()
		raw, _ := json.Marshal(data)
		req := httptest.NewRequest(method, "http://127.0.0.1"+path, bytes.NewReader(raw))
		req.RemoteAddr = "127.0.0.1:10101"
		req.Header.Set("X-Salp-CSRF", n.csrf)
		w := httptest.NewRecorder()
		n.Handler().ServeHTTP(w, req)
		if w.Code != want {
			t.Fatalf("%s: got %d: %s", path, w.Code, w.Body.String())
		}
		var out map[string]any
		if w.Code == http.StatusOK && json.Unmarshal(w.Body.Bytes(), &out) != nil {
			t.Fatal("invalid response")
		}
		return out
	}
	request(owner, "POST", "/api/network/create", map[string]any{"network_name": "Test private mesh"}, 200)
	code := request(guest, "POST", "/api/network/device", nil, 200)["device_code"].(string)
	inv := request(owner, "POST", "/api/invite/create", map[string]any{"device_code": code, "bootstrap_address": seed}, 200)["invite_code"].(string)
	request(guest, "POST", "/api/join?dry_run=true", map[string]any{"invite": inv}, 200)
	if request(guest, "GET", "/api/status", nil, 200)["joined"] != false {
		t.Fatal("dry run changed state")
	}
	request(guest, "POST", "/api/join", map[string]any{"invite": inv}, 200)
	request(guest, "POST", "/api/join", map[string]any{"invite": inv}, 409)
	probe := func(guest *Node) {
		t.Helper()
		deadline := time.Now().Add(25 * time.Second)
		var last map[string]any
		for time.Now().Before(deadline) {
			last = request(guest, "POST", "/api/network/probe", nil, 200)
			if last["connected"] == true {
				return
			}
			time.Sleep(300 * time.Millisecond)
		}
		t.Fatalf("guest could not authenticate the owner over EasyTier: %v", last)
	}
	probe(guest)
	secret := guest.privateNet.Secret
	raw, err := os.ReadFile(meshPath(guestCfg.DataDir))
	if err != nil || bytes.Contains(raw, []byte(secret)) {
		t.Fatal("profile not sealed on disk")
	}
	if err = guest.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	guest = newNode(guestCfg)
	if request(guest, "GET", "/api/status", nil, 200)["joined"] != true {
		t.Fatal("profile did not restore")
	}
	probe(guest)
}

func allowLoopbackTest(t *testing.T) {
	t.Helper()
	old := allowLoopbackBootstrapForTest
	allowLoopbackBootstrapForTest = true
	t.Cleanup(func() { allowLoopbackBootstrapForTest = old })
}
