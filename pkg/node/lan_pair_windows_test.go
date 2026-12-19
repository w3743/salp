package node

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/w3743/salp/pkg/transport"
	"github.com/w3743/salp/pkg/transport/discovery"
)

// Opt-in two-host transport check, independent of persisted device identity.
// Start with SALP_LAN_PROBE=listen, then set it to the advertised IPv4:port
// on the peer. A successful exchange does not prove private membership.
func TestLANTransportPair(t *testing.T) {
	role := os.Getenv("SALP_LAN_PROBE")
	if role == "" {
		t.Skip("two Windows hosts required")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 35*time.Second)
	defer cancel()
	d := &Node{cfg: Config{Mode: "desktop"}}
	seed := role == "listen"
	cfg := Config{Mode: "desktop", SharedFabricIPv4: "100.64.71.1", desktopLAN: seed}
	if !seed {
		ep, err := netip.ParseAddrPort(role)
		if os.Getenv("SALP_TEST_DISCOVERY") == "1" && err == nil {
			links, e := desktopLANLinks(ctx)
			if e != nil {
				t.Fatal(e)
			}
			local, e := selectDesktopLAN(links)
			if e != nil {
				t.Fatal(e)
			}
			peers, e := discovery.ScanLAN(ctx, local)
			if e != nil {
				t.Fatal(e)
			}
			found := false
			for _, candidate := range peers {
				if candidate == ep {
					found = true
				}
			}
			if !found {
				t.Fatal("expected peer absent from discovery round")
			}
			t.Log("discovery matched expected peer")
		}
		if err != nil || !ep.Addr().Is4() || !ep.Addr().IsPrivate() || ep.Port() < 11010 || ep.Port() > 11012 {
			t.Fatal("invalid peer endpoint")
		}
		cfg.SharedFabricIPv4 = "100.64.71.2"
		cfg.Peers = []string{"tcp://" + role}
	}
	fabric, err := cfg.sharedFabricConfig()
	if err != nil {
		t.Fatal(err)
	}
	if err = d.startConfiguredFabric(ctx, fabric, seed); err != nil {
		t.Fatal(err)
	}
	defer d.stopFabric()
	var c net.Conn
	send, want := "ping", "pong"
	if seed {
		l, err := d.fabric.Listen(ctx, 17071)
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		stop := context.AfterFunc(ctx, func() { l.Close() })
		defer stop()
		if os.Getenv("SALP_TEST_DISCOVERY") == "1" {
			links, e := desktopLANLinks(ctx)
			if e != nil {
				t.Fatal(e)
			}
			local, e := selectDesktopLAN(links)
			if e != nil {
				t.Fatal(e)
			}
			announceCtx, stopDiscovery := context.WithCancel(ctx)
			finished := make(chan error, 1)
			go func() { finished <- discovery.ServeLAN(announceCtx, local, netip.MustParseAddrPort(d.lanEndpoint)) }()
			defer func() {
				stopDiscovery()
				if e := <-finished; e != nil && e != context.Canceled && e != context.DeadlineExceeded {
					t.Error(e)
				}
			}()
		}
		t.Logf("ready %s", d.lanEndpoint)
		c, err = l.Accept()
		if err != nil {
			t.Fatal(err)
		}
		send, want = want, send
	} else {
		for ctx.Err() == nil {
			attempt, done := context.WithTimeout(ctx, 3*time.Second)
			c, err = d.fabric.Dial(attempt, "100.64.71.1:17071")
			done()
			if err == nil {
				break
			}
			time.Sleep(300 * time.Millisecond)
		}
		if c == nil {
			t.Fatalf("overlay dial: %v", err)
		}
	}
	defer c.Close()
	if os.Getenv("SALP_TEST_PAIRING") == "1" {
		d.fabricIPv4 = cfg.SharedFabricIPv4
		testPrivatePair(t, ctx, d, seed, c)
		return
	}
	if err := c.SetDeadline(time.Now().Add(4 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if !seed {
		if _, err := io.WriteString(c, send); err != nil {
			t.Fatal(err)
		}
	}
	buf := make([]byte, len(want))
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != want {
		t.Fatalf("unexpected response: %v", err)
	}
	if seed {
		if _, err := io.WriteString(c, send); err != nil {
			t.Fatal(err)
		}
	}
}

// In this opt-in mode the harness must relay device and invitation lines over
// trusted stdio (e.g. pinned SSH). Never log the lines or store private keys.
func testPrivatePair(t *testing.T, ctx context.Context, d *Node, owner bool, c net.Conn) {
	d.ident = testDevice(t)
	d.cfg.DataDir = t.TempDir()
	var profile privateNetwork
	var err error
	if owner {
		profile, err = createPrivateNetwork(d, "LAN test")
		if err != nil {
			t.Fatal(err)
		}
		defer clear(profile.Issuer)
	} else {
		device, e := pairingCode(d.ident)
		if e != nil {
			t.Fatal(e)
		}
		fmt.Println("DEVICE", device)
		var invite string
		if _, e = fmt.Fscanln(os.Stdin, &invite); e != nil {
			t.Fatal(e)
		}
		profile, err = readInvitation(d.ident, invite, time.Now())
		if err != nil {
			t.Fatal(err)
		}
	}
	mux, crl, err := d.startPrivateNetwork(profile)
	if err != nil {
		t.Fatal(err)
	}
	defer mux.Close()
	if owner {
		var device string
		if _, err = fmt.Fscanln(os.Stdin, &device); err != nil {
			t.Fatal(err)
		}
		invite, e := inviteDevice(profile, device)
		if e != nil {
			t.Fatal(e)
		}
		fmt.Println("INVITE", invite)
		if err = c.SetReadDeadline(time.Now().Add(12 * time.Second)); err != nil {
			t.Fatal(err)
		}
		var ack [1]byte
		if _, err = io.ReadFull(c, ack[:]); err != nil || ack[0] != 1 {
			t.Fatalf("probe acknowledgment: %v", err)
		}
		return
	}
	priv, err := d.ident.PrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(priv)
	stream, err := mux.OpenStream(ctx, crl.ownerAt, transport.ProbeProtocolID)
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	if _, err = transport.PingDropPeer(ctx, stream, priv, ed25519.PublicKey(crl.owner[:])); err != nil {
		t.Fatal(err)
	}
	t.Log("authenticated private probe succeeded")
	if _, err = c.Write([]byte{1}); err != nil {
		t.Fatal(err)
	}
}
