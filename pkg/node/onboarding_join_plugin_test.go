package node

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/w3743/salp/pkg/mailbox"
	"github.com/w3743/salp/pkg/pluginhost/pb"
	"github.com/w3743/salp/pkg/transport"
)

// loopbackOverlayBackend gives each mux a real TCP listener on loopback so
// private-network tests exercise the same TLS/admission path as a real overlay
// without requiring EasyTier or non-loopback addresses.
type loopbackOverlayBackend struct{}

func (loopbackOverlayBackend) Start(context.Context, transport.GlobalMeshConfig) error { return nil }
func (loopbackOverlayBackend) Dial(ctx context.Context, addr string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, "tcp", addr)
}
func (loopbackOverlayBackend) Listen(context.Context, uint16) (net.Listener, error) {
	return net.Listen("tcp", "127.0.0.1:0")
}
func (loopbackOverlayBackend) AddPeers([]string) error { return nil }
func (loopbackOverlayBackend) Close() error            { return nil }

func useLoopbackOverlay(t *testing.T) {
	t.Helper()
	old := sharedFabricBackend
	sharedFabricBackend = func() transport.OverlayBackend { return loopbackOverlayBackend{} }
	t.Cleanup(func() { sharedFabricBackend = old })
}

type testEchoPlugin struct{ manifest *pb.PluginManifest }

func (p *testEchoPlugin) Manifest() *pb.PluginManifest { return p.manifest }
func (p *testEchoPlugin) Serve(ctx context.Context, conn net.Conn) error {
	defer conn.Close()
	_, err := io.Copy(conn, conn)
	return err
}

func activatePrivateInTest(t *testing.T, n *Node, profile privateNetwork) {
	t.Helper()
	n.privateMu.Lock()
	err := n.activatePrivateNetwork(context.Background(), profile)
	n.privateMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
}

// A builtin plugin started before this device joins a private network must
// become reachable on the joined mux without restarting the plugin.
func TestPluginStartedBeforeJoinBecomesReachable(t *testing.T) {
	useLoopbackOverlay(t)
	ctx := context.Background()
	owner, err := New(Config{Mode: "desktop", DataDir: t.TempDir(), Role: "leaf", SharedFabricIPv4: "100.64.51.2", SharedFabricListen: true})
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close(ctx)
	guest, err := New(Config{Mode: "desktop", DataDir: t.TempDir(), Role: "leaf", SharedFabricIPv4: "100.64.51.3", SharedFabricListen: true})
	if err != nil {
		t.Fatal(err)
	}
	defer guest.Close(ctx)

	const protoID = "/salp/official/prejoin/1.0"
	plugin := &testEchoPlugin{manifest: &pb.PluginManifest{
		PluginId: "prejoin", Name: "Prejoin", Version: "1.0.0",
		RuntimeType: pb.RuntimeType_RUNTIME_BUILTIN,
		ProtocolIds: []string{protoID},
	}}
	if err := guest.manager.RegisterBuiltin(plugin); err != nil {
		t.Fatal(err)
	}
	// Started while the node has no overlay mux yet.
	if err := guest.manager.StartPlugin(ctx, "prejoin"); err != nil {
		t.Fatal(err)
	}

	mesh, err := createPrivateNetwork(owner, "plugin mesh")
	if err != nil {
		t.Fatal(err)
	}
	activatePrivateInTest(t, owner, mesh)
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
	activatePrivateInTest(t, guest, guestProfile)

	// The plugin was never restarted after the join.
	stream, err := owner.privateMux.OpenStream(ctx, guest.ident.PeerID+"@"+guest.privateMux.ListenAddr(), protoID)
	if err != nil {
		t.Fatalf("dial pre-join plugin after join: %v", err)
	}
	defer stream.Close()
	if _, err := stream.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(stream, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != "ping" {
		t.Fatalf("echo = %q, want ping", buf)
	}
}

// A relay with a saved private profile and the offline mailbox enabled must
// restore its network before initializing the mailbox, and must still serve
// persisted offline messages after a restart.
func TestPrivateRelayRestoresNetworkBeforeOfflineMailbox(t *testing.T) {
	useLoopbackOverlay(t)
	ctx := context.Background()
	dir := t.TempDir()

	setup, err := New(Config{Mode: "desktop", DataDir: dir, Role: "edge_relay", SharedFabricIPv4: "100.64.51.4", SharedFabricListen: true})
	if err != nil {
		t.Fatal(err)
	}
	mesh, err := createPrivateNetwork(setup, "relay mesh")
	if err != nil {
		t.Fatal(err)
	}
	activatePrivateInTest(t, setup, mesh)
	if err := setup.Close(ctx); err != nil {
		t.Fatal(err)
	}

	cfg := Config{Mode: "desktop", DataDir: dir, Role: "edge_relay", SharedFabricIPv4: "100.64.51.4", SharedFabricListen: true, ServeOfflineMailbox: true}
	relay, err := New(cfg)
	if err != nil {
		t.Fatalf("relay failed to start with saved profile and offline mailbox: %v", err)
	}
	if relay.privateMux == nil || relay.mux != nil {
		t.Fatal("expected restored private mux to be the active transport")
	}
	token := []byte(strings.Repeat("k", 32))
	hash := sha256.Sum256(token)
	expire := ((time.Now().Unix() / 86400) + 1) * 86400
	env := mailbox.SlotEnvelope{
		EnvelopeID:     strings.Repeat("ab", 16),
		SlotID:         strings.Repeat("cd", 32),
		Ciphertext:     make([]byte, 4096),
		AckTokenHash:   hex.EncodeToString(hash[:]),
		CoarseExpireAt: expire,
	}
	peer := relay.ident.PeerID + "@" + relay.privateMux.ListenAddr()
	client := mailbox.NewSlotClient(relay.privateMux, peer)
	if err := client.Put(ctx, env); err != nil {
		t.Fatalf("put offline envelope through relay: %v", err)
	}
	if err := relay.Close(ctx); err != nil {
		t.Fatal(err)
	}

	relay, err = New(cfg)
	if err != nil {
		t.Fatalf("relay failed to restart: %v", err)
	}
	defer relay.Close(ctx)
	peer = relay.ident.PeerID + "@" + relay.privateMux.ListenAddr()
	client = mailbox.NewSlotClient(relay.privateMux, peer)
	rows, err := client.Pull(ctx, env.SlotID, "", 4)
	if err != nil {
		t.Fatalf("pull offline envelope after relay restart: %v", err)
	}
	if len(rows) != 1 || rows[0].EnvelopeID != env.EnvelopeID {
		t.Fatalf("pulled %d envelopes after restart, want the persisted one", len(rows))
	}
	if err := client.Ack(ctx, env.SlotID, env.EnvelopeID, token); err != nil {
		t.Fatalf("ack offline envelope after relay restart: %v", err)
	}
	if rows, err = client.Pull(ctx, env.SlotID, "", 4); err != nil || len(rows) != 0 {
		t.Fatalf("envelope still present after ack: rows=%d err=%v", len(rows), err)
	}
}
