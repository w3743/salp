package node

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/w3743/salp/pkg/mailbox"
	"github.com/w3743/salp/pkg/sealer"
	"github.com/w3743/salp/pkg/transport"
	"github.com/w3743/salp/pkg/transport/easytier"
	"github.com/w3743/salp/plugins/tunnel"
)

func TestSharedFabricInvitationDoesNotCarryBootstrapOrPrivateMeshSecret(t *testing.T) {
	owner, guest := testDevice(t), testDevice(t)
	d := &Node{ident: owner, fabricIPv4: "100.64.1.2", fabric: borrowedFabric{ctx: t.Context()}}
	network, err := createPrivateNetwork(d, "Team")
	if err != nil {
		t.Fatal(err)
	}
	device, err := pairingCode(guest)
	if err != nil {
		t.Fatal(err)
	}
	code, err := inviteDevice(network, device)
	if err != nil {
		t.Fatal(err)
	}
	got, err := readInvitation(guest, code, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if got.FabricAddress != "100.64.1.2" || got.FabricRealm != sharedFabricName {
		t.Fatalf("shared invitation mixed transport and authorization: %#v", got)
	}
	if _, _, err := (&Node{ident: guest}).startPrivateNetwork(got); err == nil {
		t.Fatal("shared invitation fell back to a standalone private overlay")
	}
}

type relayOnlyFabric struct{ transport.OverlayBackend }

func (r relayOnlyFabric) Start(ctx context.Context, cfg transport.GlobalMeshConfig) error {
	cfg.DisableP2P = true
	if strings.HasPrefix(cfg.IPv4, "100.64.71.5/") {
		cfg.Listeners = []string{"tcp://0.0.0.0:11011"}
	}
	return r.OverlayBackend.Start(ctx, cfg)
}

func TestSharedFabricPrivateMembership(t *testing.T) {
	mode := os.Getenv("SALP_TEST_LIVE_ONBOARDING")
	if mode != "lan" && mode != "loopback" {
		t.Skip("set SALP_TEST_LIVE_ONBOARDING=loopback or lan for real socket integration")
	}
	// Every non-seed instance connects only to the stand-alone seed.
	// Disable automatic peer-to-peer routes to exercise actual transit.
	oldBackend := sharedFabricBackend
	sharedFabricBackend = func() transport.OverlayBackend {
		return relayOnlyFabric{easytier.NewAdapter()}
	}
	t.Cleanup(func() { sharedFabricBackend = oldBackend })
	var seedAddress string
	addrs, _ := net.InterfaceAddrs()
	for _, addr := range addrs {
		if p, err := netip.ParsePrefix(addr.String()); err == nil && p.Addr().Is4() && p.Addr().IsGlobalUnicast() {
			seedAddress = netip.AddrPortFrom(p.Addr(), 11010).String()
			break
		}
	}
	if mode == "loopback" {
		allowLoopbackTest(t)
		seedAddress = "127.0.0.1:11010"
	}
	if seedAddress == "" {
		t.Fatal("no bootstrap address")
	}
	host, _, err := net.SplitHostPort(seedAddress)
	if err != nil {
		t.Fatal(err)
	}
	newProfile := func(ip string, isSeed bool) Config {
		cfg := Config{Mode: "desktop", DataDir: t.TempDir(), Role: "leaf", SharedFabricIPv4: ip, SharedFabricListen: isSeed}
		if !isSeed {
			cfg.Peers = []string{"tcp://" + seedAddress, "tcp://" + net.JoinHostPort(host, "11011")}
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
		return d
	}
	join := func(d *Node, p privateNetwork) {
		t.Helper()
		d.privateMu.Lock()
		defer d.privateMu.Unlock()
		if err := d.activatePrivateNetwork(t.Context(), p); err != nil {
			t.Fatal(err)
		}
	}
	seed := start(newProfile("100.64.71.1", true))
	ownerCfg := newProfile("100.64.71.2", false)
	owner := start(ownerCfg)
	guestCfg := newProfile("100.64.71.3", false)
	guest := start(guestCfg)
	stranger := start(newProfile("100.64.71.4", false))
	if seed.activeMux() != nil || guest.activeMux() != nil {
		t.Fatal("joining the shared fabric silently granted private network access")
	}
	team, err := createPrivateNetwork(owner, "Team")
	if err != nil {
		t.Fatal(err)
	}
	join(owner, team)
	dev, err := pairingCode(guest.ident)
	if err != nil {
		t.Fatal(err)
	}
	inv, err := inviteDevice(team, dev)
	if err != nil {
		t.Fatal(err)
	}
	p, err := readInvitation(guest.ident, inv, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	join(guest, p)
	otherNetwork, err := createPrivateNetwork(stranger, "Different network")
	if err != nil {
		t.Fatal(err)
	}
	join(stranger, otherNetwork)

	check := func(d *Node) {
		t.Helper()
		wait, cancel := context.WithTimeout(t.Context(), 25*time.Second)
		defer cancel()
		target := owner.ident.PeerID + "@100.64.71.2:8800"
		priv, err := d.ident.PrivateKey()
		if err != nil {
			t.Fatal(err)
		}
		defer clear(priv)
		ownerKey, err := owner.ident.PublicKey()
		if err != nil {
			t.Fatal(err)
		}
		for {
			attempt, stop := context.WithTimeout(wait, 2*time.Second)
			stream, err := d.activeMux().OpenStream(attempt, target, transport.ProbeProtocolID)
			if err == nil {
				_, err = transport.PingDropPeer(attempt, stream, priv, ownerKey, false)
				_ = stream.Close()
			}
			stop()
			if err == nil {
				return
			}
			if wait.Err() != nil {
				t.Fatalf("shared fabric could not reach member: %v", err)
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
	check(guest)
	// Establish raw fabric reachability first, so rejection cannot be confused
	// with lack of a route. Then require a real TLS failure for another group.
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	raw, err := stranger.fabric.Dial(ctx, "100.64.71.2:8800")
	if err != nil {
		t.Fatalf("unrelated device was not on the same fabric: %v", err)
	}
	_ = raw.Close()
	target := owner.ident.PeerID + "@100.64.71.2:8800"
	if stream, err := stranger.activeMux().OpenStream(ctx, target, transport.ProbeProtocolID); err == nil {
		_ = stream.Close()
		t.Fatal("unrelated private membership crossed the shared fabric")
	}
	if _, err := readInvitation(stranger.ident, inv, time.Now()); err == nil {
		t.Fatal("stranger could import a device-bound invitation")
	}
	if err := guest.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	guest = start(guestCfg)
	if guest.activeMux() == nil {
		t.Fatal("private membership did not restore on the shared fabric")
	}
	check(guest)
	// Restart the admitted owner as an offline-mailbox relay, then cut the
	// only initially available transit seed. Keep both private muxes running.
	if err := owner.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	ownerCfg.Role, ownerCfg.ServeOfflineMailbox = "edge_relay", true
	owner = start(ownerCfg)
	check(guest)
	start(newProfile("100.64.71.5", true))
	if err := seed.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	check(guest)
	client := mailbox.NewSlotClient(guest.activeMux(), target)
	token := bytes.Repeat([]byte{7}, 32)
	digest := sha256.Sum256(token)
	envelope := mailbox.SlotEnvelope{SlotID: strings.Repeat("ab", 32), EnvelopeID: strings.Repeat("cd", 16), Ciphertext: bytes.Repeat([]byte{32}, 4096), AckTokenHash: hex.EncodeToString(digest[:]), CoarseExpireAt: (time.Now().Unix()/86400 + 1) * 86400}
	mailboxCtx, cancelMailbox := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancelMailbox()
	if err := client.Put(mailboxCtx, envelope); err != nil {
		t.Fatalf("after primary loss put: %v", err)
	}
	rows, err := client.Pull(mailboxCtx, envelope.SlotID, "", 4)
	if err != nil || len(rows) != 1 || rows[0].EnvelopeID != envelope.EnvelopeID {
		t.Fatalf("after primary loss pull: count=%d err=%v", len(rows), err)
	}
	if err := client.Ack(mailboxCtx, envelope.SlotID, envelope.EnvelopeID, token); err != nil {
		t.Fatalf("after primary loss ack: %v", err)
	}
	checkSharedFabricTCPTunnel(t, owner, guest, stranger, target)

}

func TestRelayURIValidationAndLimits(t *testing.T) {
	for _, raw := range []string{"tcp://relay.example:11010", "udp://192.0.2.5:2211", "ws://[2001:db8::1]:80/salp", "wss://relay.example:443/mesh"} {
		if _, err := validateRelayURI(raw); err != nil {
			t.Errorf("%s: %v", raw, err)
		}
	}
	for _, raw := range []string{"http://relay.example:11010", "tcp://127.0.0.1:11010", "tcp://[::ffff:127.0.0.1]:11010", "tcp://LOCALHOST.:11010", "tcp://relay.example", "tcp://relay.example:65536", "wss://user@relay.example:443", "wss://relay.example:443?secret=x", "tcp://relay.example:7/x", "tcp://bad_.example:5", "tcp://example.test:1\t"} {
		if _, err := validateRelayURI(raw); err == nil {
			t.Errorf("accepted %s", raw)
		}
	}
	if _, err := fabricPeers([]string{"tcp://RELAY.example.:11010", "tcp://relay.example:11010"}); err == nil {
		t.Fatal("duplicate accepted")
	}
	if _, err := fabricPeers(make([]string, 6)); err == nil {
		t.Fatal("size cap not enforced")
	}
}

func TestDesktopRelaySetupAndRestart(t *testing.T) {
	old := sharedFabricBackend
	sharedFabricBackend = func() transport.OverlayBackend { return loopbackOverlayBackend{} }
	t.Cleanup(func() { sharedFabricBackend = old })
	cfg := Config{Mode: "desktop", DataDir: t.TempDir(), Role: "leaf"}
	start := func() *Node {
		t.Helper()
		n, err := New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = n.Close(t.Context()) })
		return n
	}
	request := func(n *Node, csrf, path, body string, status int) {
		t.Helper()
		r := httptest.NewRequest("POST", "http://127.0.0.1"+path, strings.NewReader(body))
		r.RemoteAddr = "127.0.0.1:10101"
		r.Header.Set("X-Salp-CSRF", csrf)
		w := httptest.NewRecorder()
		n.Handler().ServeHTTP(w, r)
		if w.Code != status {
			t.Fatalf("%s: got %d: %s", path, w.Code, w.Body.String())
		}
	}
	n := start()
	request(n, n.csrf, "/api/network/create", `{"network_name":"Before fabric"}`, 409)
	request(n, "", "/api/network/fabric", `{"relays":"tcp://10.0.0.5:11010"}`, 401)
	request(n, n.csrf, "/api/network/fabric", `{"relays":"tcp://127.0.0.1:11010"}`, 400)
	request(n, n.csrf, "/api/network/fabric", `{"relays":"tcp://10.0.0.5:11010","isolation_key":"removed"}`, 400)
	if n.fabric != nil {
		t.Fatal("removed mode started a transport")
	}
	request(n, n.csrf, "/api/network/fabric", `{"relays":"tcp://10.0.0.5:11010"}`, 200)
	if n.ensurePublicGroup != nil {
		members := n.publicGroupMembers()
		found := false
		for _, id := range members {
			if id == n.ident.PeerID {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("expected node %s in public group members, got %v", n.ident.PeerID, members)
		}
	}
	request(n, n.csrf, "/api/network/create", `{"network_name":"Test"}`, 200)
	request(n, n.csrf, "/api/network/fabric", `{"relays":"tcp://10.0.0.6:11010"}`, 409)
	ip := n.fabricIPv4
	if err := n.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	n = start()
	if n.fabricIPv4 != ip || n.privateNet == nil || n.privateNet.FabricRealm != sharedFabricName || n.privateMux == nil {
		t.Fatal("sealed settings and private admission did not restore")
	}
}

func TestFabricEncryptionAndLocalPolicy(t *testing.T) {
	cfg := Config{SharedFabricIPv4: "100.64.81.2", Peers: []string{"tcp://seed.example:11010"}}
	f, err := cfg.sharedFabricConfig()
	if err != nil || f.Encryption == nil || !*f.Encryption || f.DisableP2P {
		t.Fatalf("standard configuration does not enforce encryption and allow direct paths: %v %v", f, err)
	}
	if f.NetworkName != sharedFabricName || f.NetworkSecret != "" || len(f.Peers) != 1 || f.Peers[0] != cfg.Peers[0] {
		t.Fatalf("custom seed does not use the common fabric: %+v", f)
	}
}

func TestRemovedIsolatedFabricDoesNotSilentlyJoinPublicFabric(t *testing.T) {
	dir := t.TempDir()
	configFile := filepath.Join(dir, "node.json")
	if err := os.WriteFile(configFile, []byte(`{"shared_fabric_ipv4":"100.64.81.2","shared_fabric_isolation_key":"removed"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfig(configFile); err == nil || !strings.Contains(err.Error(), "was removed") {
		t.Fatalf("old headless configuration was not rejected: %v", err)
	}
	cfg := Config{Mode: "desktop", DataDir: dir, Role: "leaf"}
	n, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close(t.Context())
	raw := []byte(`{"ipv4":"100.64.81.2","relays":"tcp://seed.example:11010","isolation_key":"removed"}`)
	if err := sealer.AtomicWriteSealedFile(t.Context(), n.sealer, fabricSettingsPath(dir), fabricSettingsLabel, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadFabricSettings(t.Context(), cfg, n.sealer); err == nil || !strings.Contains(err.Error(), "isolation_key") {
		t.Fatalf("old sealed desktop settings were not rejected: %v", err)
	}
}

func checkSharedFabricTCPTunnel(t *testing.T, owner, guest, stranger *Node, target string) {
	t.Helper()
	var hits atomic.Int32
	payload := bytes.Repeat([]byte{0x00, 0x5a, 0xff}, 4096)
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		hits.Add(1)
		if req.Method != http.MethodPost || req.URL.Path != "/echo" {
			http.Error(w, "unexpected request", http.StatusBadRequest)
			return
		}
		body, err := io.ReadAll(io.LimitReader(req.Body, int64(len(payload))+1))
		if err != nil || !bytes.Equal(body, payload) {
			http.Error(w, "unexpected payload", http.StatusBadRequest)
			return
		}
		_, _ = w.Write(body)
	}))
	defer backend.Close()

	svc, err := tunnel.NewService(tunnel.Config{
		Targets:   map[string]string{"echo": strings.TrimPrefix(backend.URL, "http://")},
		Authorize: func(peer string) bool { return peer == guest.ident.PeerID },
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := owner.activeMux().RegisterProtocol(tunnel.ProtocolTunnel, svc.HandleStream); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	stream, err := tunnel.Client(ctx, guest.activeMux(), target, "echo")
	if err != nil {
		t.Fatalf("admitted member could not open TCP tunnel: %v", err)
	}
	defer stream.Close()
	deadline, _ := ctx.Deadline()
	if err := stream.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, backend.URL+"/echo", bytes.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	if err := req.Write(stream); err != nil {
		t.Fatal(err)
	}
	res, err := http.ReadResponse(bufio.NewReader(stream), req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	got, err := io.ReadAll(io.LimitReader(res.Body, int64(len(payload))+1))
	if err != nil || res.StatusCode != http.StatusOK || !bytes.Equal(got, payload) {
		t.Fatalf("TCP tunnel changed application data: status=%d bytes=%d err=%v", res.StatusCode, len(got), err)
	}
	if s, err := tunnel.Client(ctx, guest.activeMux(), target, "unpublished"); err == nil {
		_ = s.Close()
		t.Fatal("TCP tunnel accepted an unpublished target")
	}
	if s, err := tunnel.Client(ctx, stranger.activeMux(), target, "echo"); err == nil {
		_ = s.Close()
		t.Fatal("TCP tunnel accepted a device in a different private network")
	}
	if ctx.Err() != nil {
		t.Fatalf("TCP tunnel rejections did not complete within deadline: %v", ctx.Err())
	}
	if n := hits.Load(); n != 1 {
		t.Fatalf("loopback service received %d requests; want exactly one", n)
	}
}

func TestFabricSettingsEmptyRelaysDoNotShadowEnv(t *testing.T) {
	t.Setenv("SALP_PUBLIC_RELAYS", "tcp://192.0.2.1:11010")
	f := fabricSettings{IPv4: "100.64.0.1"}
	cfg := f.apply(Config{})
	if len(cfg.Peers) != 1 || cfg.Peers[0] != "tcp://192.0.2.1:11010" {
		t.Fatalf("empty sealed relays did not fall back to env: %v", cfg.Peers)
	}
	if cfg.SharedFabricIPv4 != "100.64.0.1" {
		t.Fatalf("ipv4 lost: %q", cfg.SharedFabricIPv4)
	}
	f2 := fabricSettings{IPv4: "100.64.0.1", Relays: "tcp://198.51.100.9:11010"}
	cfg2 := f2.apply(Config{})
	if len(cfg2.Peers) != 1 || cfg2.Peers[0] != "tcp://198.51.100.9:11010" {
		t.Fatalf("explicit sealed relays not honored: %v", cfg2.Peers)
	}
}
