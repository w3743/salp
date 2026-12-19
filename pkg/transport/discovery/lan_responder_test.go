package discovery

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestLANReplyBudget(t *testing.T) {
	var b replyBudget
	now := time.Unix(1, 0)
	for i := byte(1); i <= 9; i++ {
		ip := netip.AddrFrom4([4]byte{192, 168, 1, i})
		if b.allow(now, ip) != (i <= 8) || b.allow(now, ip) {
			t.Fatalf("incorrect budget for %v", ip)
		}
	}
	if !b.allow(now.Add(time.Second), netip.MustParseAddr("192.168.1.1")) {
		t.Fatal("budget did not reset")
	}
}

func TestLANResponderScope(t *testing.T) {
	local := netip.MustParsePrefix("192.168.1.2/24")
	for _, addr := range []string{"192.168.1.3:11011", "192.168.1.2:22", "0.0.0.0:11010"} {
		if ServeLAN(t.Context(), local, netip.MustParseAddrPort(addr)) == nil {
			t.Fatalf("accepted %s", addr)
		}
	}
	for _, early := range []bool{false, true} {
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		addr := c.LocalAddr().(*net.UDPAddr)
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan error, 1)
		window := 50 * time.Millisecond
		if early {
			window = time.Minute
		}
		go func() { done <- serveQueries(ctx, c, local, 11011, window) }()
		if early {
			cancel()
		}
		select {
		case err := <-done:
			cancel()
			if early && !errors.Is(err, context.Canceled) || !early && err != nil {
				t.Fatalf("unexpected stop: %v", err)
			}
		case <-time.After(time.Second):
			cancel()
			t.Fatal("responder did not stop")
		}
		again, err := net.ListenUDP("udp4", addr)
		if err != nil {
			t.Fatal(err)
		}
		again.Close()
	}
}
