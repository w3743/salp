package node

import (
	"net/http/httptest"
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
	mesh, err := createPrivateNetwork(&Node{ident: owner, fabricIPv4: "100.64.1.2", fabric: loopbackOverlayBackend{}, cfg: Config{OverlayPort: 8800}}, "Team")
	if err != nil {
		t.Fatal(err)
	}
	dev, err := pairingCode(guest)
	if err != nil {
		t.Fatal(err)
	}
	invite, err := inviteDevice(mesh, dev)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(invite, invitePrefix) {
		t.Fatal("invalid invitation encoding")
	}
	got, err := readInvitation(guest, invite, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if got.ID != mesh.ID || got.FabricAddress != mesh.FabricAddress || len(got.Issuer) != 0 {
		t.Fatal("bad guest profile")
	}
	if _, err = readInvitation(other, invite, time.Now()); err == nil {
		t.Fatal("unrelated device accepted invitation")
	}
	if _, err = readInvitation(guest, invite, time.Now().Add(25*time.Hour)); err == nil {
		t.Fatal("expired invitation accepted")
	}
	if _, err = inviteDevice(got, dev); err == nil {
		t.Fatal("guest could issue invitations")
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

func allowLoopbackTest(t *testing.T) {
	t.Helper()
	old := allowLoopbackBootstrapForTest
	allowLoopbackBootstrapForTest = true
	t.Cleanup(func() { allowLoopbackBootstrapForTest = old })
}
