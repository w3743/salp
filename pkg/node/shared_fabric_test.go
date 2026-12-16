package node

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/w3743/salp/pkg/transport"
	"github.com/w3743/salp/pkg/transport/easytier"
)

func TestSharedFabricInvitationDoesNotCarryBootstrapOrPrivateMeshSecret(t *testing.T) {
	owner, guest := testDevice(t), testDevice(t)
	d := &Node{ident: owner, cfg: Config{SharedFabricIPv4: "100.64.1.2"}, fabric: borrowedFabric{ctx: t.Context()}}
	network, err := createPrivateNetwork(d, "Team")
	if err != nil {
		t.Fatal(err)
	}
	device, err := pairingCode(guest)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = inviteDevice(network, device, "192.168.0.1:11010"); err == nil {
		t.Fatal("shared invitation accepted a bootstrap override")
	}
	code, err := inviteDevice(network, device, "")
	if err != nil {
		t.Fatal(err)
	}
	got, err := readInvitation(guest, code, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if got.FabricAddress != "100.64.1.2" || got.SeedAddress != "" || got.Secret != "" {
		t.Fatalf("shared invitation mixed transport and authorization: %#v", got)
	}
	if _, err := (&Node{ident: guest}).startPrivateNetwork(got); err == nil {
		t.Fatal("shared invitation fell back to a standalone private overlay")
	}
}

type relayOnlyFabric struct{ transport.OverlayBackend }

func (r relayOnlyFabric) Start(ctx context.Context, cfg transport.GlobalMeshConfig) error {
	cfg.DisableP2P = true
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
	seedAddress := localSeed()
	if mode == "loopback" {
		seedAddress = "127.0.0.1:11010"
	}
	if seedAddress == "" {
		t.Fatal("no bootstrap address")
	}
	newProfile := func(ip string, isSeed bool) Config {
		cfg := Config{Mode: "desktop", DataDir: t.TempDir(), Role: "leaf", SharedFabricIPv4: ip, SharedFabricListen: isSeed}
		if !isSeed {
			cfg.Peers = []string{"tcp://" + seedAddress}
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
	owner := start(newProfile("100.64.71.2", false))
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
	inv, err := inviteDevice(team, dev, "")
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
				_, err = transport.PingDropPeer(attempt, stream, priv, ownerKey)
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
}
