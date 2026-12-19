package node

import (
	"context"
	"io"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"
)

// Opt-in two-host transport check, independent of persisted device identity.
// Start with SALP_LAN_PROBE=listen, then set it to the advertised IPv4:port
// on the peer. A successful exchange does not prove private membership.
func TestLANTransportPair(t *testing.T) {
	role := os.Getenv("SALP_LAN_PROBE")
	if role == "" {
		t.Skip("two Windows hosts required")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
	defer cancel()
	d := &Node{cfg: Config{Mode: "desktop"}}
	seed := role == "listen"
	cfg := Config{Mode: "desktop", SharedFabricIPv4: "100.64.71.1", desktopLAN: seed}
	if !seed {
		ep, err := netip.ParseAddrPort(role)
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
