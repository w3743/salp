package node

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/w3743/salp/pkg/identity"
	"github.com/w3743/salp/pkg/transport"
)

// renewTestBackend mimics the shared fabric's address mapping for the fake
// TCP overlay: dials to a fabric address inside 100.64.0.0/10 are rewritten
// to loopback (where the test muxes actually listen), exactly as the real
// easytier fabric maps virtual addresses onto its transport.
type renewTestBackend struct{}

func (renewTestBackend) Start(context.Context, transport.GlobalMeshConfig) error { return nil }
func (renewTestBackend) Dial(ctx context.Context, addr string) (net.Conn, error) {
	if host, port, err := net.SplitHostPort(addr); err == nil {
		if ip, perr := netip.ParseAddr(host); perr == nil && sharedFabricRange.Contains(ip) {
			addr = net.JoinHostPort("127.0.0.1", port)
		}
	}
	var d net.Dialer
	return d.DialContext(ctx, "tcp", addr)
}
func (renewTestBackend) Listen(context.Context, uint16) (net.Listener, error) {
	return net.Listen("tcp", "127.0.0.1:0")
}
func (renewTestBackend) AddPeers([]string) error { return nil }
func (renewTestBackend) Close() error            { return nil }

func useRenewTestOverlay(t *testing.T) {
	t.Helper()
	old := sharedFabricBackend
	sharedFabricBackend = func() transport.OverlayBackend { return renewTestBackend{} }
	t.Cleanup(func() { sharedFabricBackend = old })
}

// memRenewStream is an in-memory transport.Stream for exercising the
// renewal protocol handler synchronously.
type memRenewStream struct {
	peerID string
	in     []byte
	out    []byte
	inPos  int
}

func (s *memRenewStream) Read(p []byte) (int, error) {
	if s.inPos >= len(s.in) {
		return 0, io.EOF
	}
	n := copy(p, s.in[s.inPos:])
	s.inPos += n
	return n, nil
}
func (s *memRenewStream) Write(p []byte) (int, error) {
	s.out = append(s.out, p...)
	return len(p), nil
}
func (s *memRenewStream) Close() error                     { return nil }
func (s *memRenewStream) LocalAddr() net.Addr              { return nil }
func (s *memRenewStream) RemoteAddr() net.Addr             { return nil }
func (s *memRenewStream) SetDeadline(time.Time) error      { return nil }
func (s *memRenewStream) SetReadDeadline(time.Time) error  { return nil }
func (s *memRenewStream) SetWriteDeadline(time.Time) error { return nil }
func (s *memRenewStream) ProtocolID() string               { return admissionRenewProtocol }
func (s *memRenewStream) PeerID() string                   { return s.peerID }

// newRenewTestMesh builds an owner profile over a throwaway device.
func newRenewTestMesh(t *testing.T) (privateNetwork, *identity.NodeIdentity) {
	t.Helper()
	owner := testDevice(t)
	mesh, err := createPrivateNetwork(&Node{ident: owner, fabricIPv4: "100.64.1.2", fabric: loopbackOverlayBackend{}, cfg: Config{OverlayPort: 8800}}, "renew mesh")
	if err != nil {
		t.Fatal(err)
	}
	return mesh, owner
}

func renewRequestFrame(t *testing.T, cert []byte) []byte {
	t.Helper()
	req, err := json.Marshal(admissionRenewRequest{Admission: json.RawMessage(cert)})
	if err != nil {
		t.Fatal(err)
	}
	return append(req, '\n')
}

func decodeRenewResponse(t *testing.T, s *memRenewStream) admissionRenewResponse {
	t.Helper()
	var resp admissionRenewResponse
	if err := json.Unmarshal(s.out, &resp); err != nil {
		t.Fatalf("decode renewal response %q: %v", s.out, err)
	}
	return resp
}

// An in-window member certificate is renewed with the member TTL, and the
// renewed certificate keeps the identity and network bindings.
func TestServeAdmissionRenewInWindow(t *testing.T) {
	mesh, _ := newRenewTestMesh(t)
	guest := testDevice(t)
	rootPriv := ed25519.NewKeyFromSeed(mesh.Issuer)
	defer clear(rootPriv)
	guestCert, err := signedAdmission(mesh.ID, guest.SignPublic, rootPriv, 3*24*time.Hour, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	guestPubRaw, err := base64.RawURLEncoding.DecodeString(guest.SignPublic)
	if err != nil {
		t.Fatal(err)
	}
	stream := &memRenewStream{peerID: identity.PeerIDFromPublic(ed25519.PublicKey(guestPubRaw)), in: renewRequestFrame(t, guestCert)}
	if err := (&Node{}).serveAdmissionRenew(stream, mesh); err != nil {
		t.Fatal(err)
	}
	resp := decodeRenewResponse(t, stream)
	if resp.Error != "" {
		t.Fatalf("renewal rejected: %s", resp.Error)
	}
	if len(resp.Admission) == 0 {
		t.Fatal("empty renewed certificate")
	}
	rootRaw, err := decode32(mesh.Root)
	if err != nil {
		t.Fatal(err)
	}
	claims, err := identity.VerifyAdmissionCert(resp.Admission, rootRaw[:], time.Now())
	if err != nil {
		t.Fatalf("renewed certificate invalid: %v", err)
	}
	if claims.NetworkID != mesh.ID {
		t.Fatalf("network binding lost: %s", claims.NetworkID)
	}
	pub, err := guest.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	if !claims.SubjectPubKey.Equal(pub) || claims.PeerID != identity.PeerIDFromPublic(pub) {
		t.Fatal("subject/peer binding lost")
	}
	if d := claims.ExpiresAt.Sub(time.Now()); d < 29*24*time.Hour || d > 31*24*time.Hour {
		t.Fatalf("renewed TTL = %v, want ~%v", d, memberAdmissionTTL)
	}
	if resp.ExpiresAt != claims.ExpiresAt.Unix() {
		t.Fatal("response expiry mismatch")
	}
}

// Rejections: out-of-window, wrong network, requester mismatch, empty frame.
func TestServeAdmissionRenewRejections(t *testing.T) {
	mesh, _ := newRenewTestMesh(t)
	guest, other := testDevice(t), testDevice(t)
	rootPriv := ed25519.NewKeyFromSeed(mesh.Issuer)
	defer clear(rootPriv)
	guestPubRaw, err := base64.RawURLEncoding.DecodeString(guest.SignPublic)
	if err != nil {
		t.Fatal(err)
	}
	otherPubRaw, err := base64.RawURLEncoding.DecodeString(other.SignPublic)
	if err != nil {
		t.Fatal(err)
	}
	guestPeer := identity.PeerIDFromPublic(ed25519.PublicKey(guestPubRaw))
	inWindow, err := signedAdmission(mesh.ID, guest.SignPublic, rootPriv, 3*24*time.Hour, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	outOfWindow, err := signedAdmission(mesh.ID, guest.SignPublic, rootPriv, 30*24*time.Hour, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	otherNetwork, err := signedAdmission("salp-ffffffffffffffffffffffffffffffff", guest.SignPublic, rootPriv, 3*24*time.Hour, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		cert []byte
		peer string
		want string
	}{
		{"out of window", outOfWindow, guestPeer, "not in renewal window"},
		{"wrong network", otherNetwork, guestPeer, "another network"},
		{"requester mismatch", inWindow, identity.PeerIDFromPublic(ed25519.PublicKey(otherPubRaw)), "identity does not match"},
		{"empty request", nil, guestPeer, "incomplete renewal request"},
		{"null request", []byte("null"), guestPeer, "incomplete renewal request"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			in := renewRequestFrame(t, c.cert)
			switch c.name {
			case "empty request":
				in = []byte("{}\n")
			case "null request":
				// A request whose admission field marshals as JSON null.
				in = []byte("{\"admission\":null}\n")
			}
			stream := &memRenewStream{peerID: c.peer, in: in}
			if err := (&Node{}).serveAdmissionRenew(stream, mesh); err != nil {
				t.Fatalf("handler error (want a rejection frame): %v", err)
			}
			resp := decodeRenewResponse(t, stream)
			if !strings.Contains(resp.Error, c.want) {
				t.Fatalf("rejection = %q, want %q", resp.Error, c.want)
			}
			if len(resp.Admission) != 0 {
				t.Fatal("rejection carried a certificate")
			}
		})
	}
}

// The owner's local renewal path: in-window re-signs and seals; out-of-window
// and unjoined are rejected; the method gate holds.
func TestHandleNetworkRenewOwnerLocal(t *testing.T) {
	mesh, owner := newRenewTestMesh(t)
	seal, err := nodeSealer(Config{})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	inWindow, err := renewMemberAdmission(mesh, owner.SignPublic, 5*24*time.Hour, time.Now())
	if err != nil {
		t.Fatal(err)
	}

	// GET rejected.
	n := &Node{ident: owner, privateNet: &mesh, sealer: seal, cfg: Config{DataDir: dir}}
	rr := httptest.NewRecorder()
	n.handleNetworkRenew(rr, httptest.NewRequest(http.MethodGet, "/api/network/renew", nil))
	if rr.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET: got %d want 405", rr.Code)
	}

	// Not joined.
	n2 := &Node{ident: owner, sealer: seal, cfg: Config{DataDir: dir}}
	rr = httptest.NewRecorder()
	n2.handleNetworkRenew(rr, httptest.NewRequest(http.MethodPost, "/api/network/renew", nil))
	if rr.Code != http.StatusConflict {
		t.Fatalf("unjoined: got %d want 409", rr.Code)
	}

	// Out of window (the 365-day owner certificate).
	rr = httptest.NewRecorder()
	n.handleNetworkRenew(rr, httptest.NewRequest(http.MethodPost, "/api/network/renew", nil))
	if rr.Code != http.StatusConflict || !strings.Contains(rr.Body.String(), "not in renewal window") {
		t.Fatalf("out of window: got %d %s", rr.Code, rr.Body.String())
	}

	// In window: renewed, sealed, bindings preserved.
	n.privateNet.Admission = inWindow
	rr = httptest.NewRecorder()
	n.handleNetworkRenew(rr, httptest.NewRequest(http.MethodPost, "/api/network/renew", nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("renew: got %d %s", rr.Code, rr.Body.String())
	}
	var resp struct {
		OK        bool   `json:"ok"`
		ExpiresAt int64  `json:"expires_at"`
		AppliesOn string `json:"applies_on"`
		NetworkID string `json:"network_id"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if !resp.OK || resp.AppliesOn != "restart" || resp.NetworkID != mesh.ID {
		t.Fatalf("unexpected response: %+v", resp)
	}
	if d := time.Duration(resp.ExpiresAt-time.Now().Unix()) * time.Second; d < 29*24*time.Hour || d > 31*24*time.Hour {
		t.Fatalf("renewed TTL = %v", d)
	}
	if string(n.privateNet.Admission) == string(inWindow) {
		t.Fatal("profile admission not swapped")
	}
	rootRaw, err := decode32(mesh.Root)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := owner.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	claims, err := identity.VerifyAdmissionCert(n.privateNet.Admission, rootRaw[:], time.Now())
	if err != nil || claims.NetworkID != mesh.ID || !claims.SubjectPubKey.Equal(pub) {
		t.Fatalf("renewed certificate binding lost: %v", err)
	}
	if _, err := os.Stat(meshPath(dir)); err != nil {
		t.Fatalf("sealed profile missing: %v", err)
	}
}

// End-to-end over the private mux: a guest with an in-window certificate
// renews through the owner's renewal service and the renewed certificate is
// sealed on the guest; the owner's own admission is untouched.
func TestHandleNetworkRenewGuestOverMux(t *testing.T) {
	useRenewTestOverlay(t)
	ctx := context.Background()
	ownerDir, guestDir := t.TempDir(), t.TempDir()
	owner, err := New(Config{Mode: "desktop", DataDir: ownerDir, Role: "leaf", SharedFabricIPv4: "100.64.51.2", SharedFabricListen: true})
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close(ctx)
	guest, err := New(Config{Mode: "desktop", DataDir: guestDir, Role: "leaf", SharedFabricIPv4: "100.64.51.3", SharedFabricListen: true})
	if err != nil {
		t.Fatal(err)
	}
	defer guest.Close(ctx)

	mesh, err := createPrivateNetwork(owner, "renew mesh")
	if err != nil {
		t.Fatal(err)
	}
	activatePrivateInTest(t, owner, mesh)
	// The loopback backend listens on an ephemeral port; point the guest
	// profile at the owner's actual address exactly as a real network would.
	_, ownerPortStr, err := net.SplitHostPort(owner.privateMux.ListenAddr())
	if err != nil {
		t.Fatal(err)
	}
	ownerPort, err := strconv.Atoi(ownerPortStr)
	if err != nil {
		t.Fatal(err)
	}
	deviceCode, err := pairingCode(guest.ident)
	if err != nil {
		t.Fatal(err)
	}
	invite, err := inviteDevice(mesh, deviceCode)
	if err != nil {
		t.Fatal(err)
	}
	guestProfile, err := readInvitation(guest.ident, invite, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	guestProfile.Admission, err = renewMemberAdmission(mesh, guest.ident.SignPublic, 3*24*time.Hour, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	// The test backend maps the fabric address onto loopback; the profile
	// keeps the production shape (fabric address + owner mux port).
	guestProfile.SeedMuxPort = uint16(ownerPort)
	activatePrivateInTest(t, guest, guestProfile)
	original := guest.privateNet.Admission

	rr := httptest.NewRecorder()
	guest.handleNetworkRenew(rr, httptest.NewRequest(http.MethodPost, "/api/network/renew", nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("renew: got %d %s", rr.Code, rr.Body.String())
	}
	var resp struct {
		OK        bool   `json:"ok"`
		ExpiresAt int64  `json:"expires_at"`
		AppliesOn string `json:"applies_on"`
		NetworkID string `json:"network_id"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if !resp.OK || resp.AppliesOn != "restart" || resp.NetworkID != mesh.ID {
		t.Fatalf("unexpected response: %+v", resp)
	}
	if d := time.Duration(resp.ExpiresAt-time.Now().Unix()) * time.Second; d < 29*24*time.Hour || d > 31*24*time.Hour {
		t.Fatalf("renewed TTL = %v", d)
	}
	if string(guest.privateNet.Admission) == string(original) {
		t.Fatal("guest profile admission not swapped")
	}
	rootRaw, err := decode32(mesh.Root)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := guest.ident.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	claims, err := identity.VerifyAdmissionCert(guest.privateNet.Admission, rootRaw[:], time.Now())
	if err != nil || claims.NetworkID != mesh.ID || !claims.SubjectPubKey.Equal(pub) {
		t.Fatalf("renewed certificate binding lost: %v", err)
	}
	if _, err := os.Stat(meshPath(guestDir)); err != nil {
		t.Fatalf("guest sealed profile missing: %v", err)
	}
	// The owner's own admission is untouched.
	ownerExp, err := admissionExpiry(owner.privateNet.Admission)
	if err != nil || ownerExp.Sub(time.Now()) < 364*24*time.Hour {
		t.Fatalf("owner admission changed: %v %v", ownerExp, err)
	}
	// An immediate second renewal is out of window (the renewed 30-day cert).
	rr = httptest.NewRecorder()
	guest.handleNetworkRenew(rr, httptest.NewRequest(http.MethodPost, "/api/network/renew", nil))
	if rr.Code != http.StatusConflict {
		t.Fatalf("second renew: got %d want 409: %s", rr.Code, rr.Body.String())
	}
}
