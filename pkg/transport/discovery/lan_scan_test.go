package discovery

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestLANScanReleasesSocket(t *testing.T) {
	for _, cancelEarly := range []bool{true, false} {
		t.Run(map[bool]string{true: "cancel", false: "timeout"}[cancelEarly], func(t *testing.T) {
			bind := func() *net.UDPConn {
				c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { c.Close() })
				return c
			}
			peer, client := bind(), bind()
			addr := client.LocalAddr().(*net.UDPAddr)
			p, err := NewLANProbe(netip.MustParsePrefix("192.168.1.2/24"))
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			window := 80 * time.Millisecond
			if cancelEarly {
				window = 10 * time.Second
			}
			done := make(chan error, 1)
			go func() {
				_, err := p.scan(ctx, client, peer.LocalAddr().(*net.UDPAddr).AddrPort(), window)
				done <- err
			}()
			peer.SetReadDeadline(time.Now().Add(2 * time.Second))
			var buf [64]byte
			if n, _, err := peer.ReadFromUDP(buf[:]); err != nil || n != probeSize {
				t.Fatalf("query: %d %v", n, err)
			}
			if cancelEarly {
				cancel()
			}
			select {
			case err := <-done:
				if cancelEarly && !errors.Is(err, context.Canceled) || !cancelEarly && err != nil {
					t.Fatal(err)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("scan did not return promptly")
			}
			again, err := net.ListenUDP("udp4", addr)
			if err != nil {
				t.Fatalf("scan retained socket: %v", err)
			}
			again.Close()
		})
	}
}

// Simulate two private addresses on real loopback sockets without sending
// broadcasts to any physical network. Only the UDP addresses are translated.
type loopbackLAN struct {
	*net.UDPConn
	peer        netip.AddrPort
	source      netip.AddrPort
	destination netip.AddrPort
}

func (l loopbackLAN) ReadFromUDPAddrPort(buf []byte) (int, netip.AddrPort, error) {
	n, addr, err := l.UDPConn.ReadFromUDPAddrPort(buf)
	if err == nil && addr == l.peer {
		return n, l.source, nil
	}
	return n, addr, err
}

func (l loopbackLAN) WriteToUDPAddrPort(buf []byte, dst netip.AddrPort) (int, error) {
	if dst != l.destination {
		return 0, errors.New("unexpected discovery destination")
	}
	return l.UDPConn.WriteToUDPAddrPort(buf, l.peer)
}

func TestLANDiscoveryRoundTrip(t *testing.T) {
	bind := func() *net.UDPConn {
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	a, b := bind(), bind()
	guest := netip.MustParsePrefix("192.168.7.2/24")
	owner := netip.MustParsePrefix("192.168.7.3/24")
	querySource := netip.AddrPortFrom(guest.Addr(), 54000)
	broadcast := netip.AddrPortFrom(netip.MustParseAddr("192.168.7.255"), LANDiscoveryPort)
	responder := loopbackLAN{b, a.LocalAddr().(*net.UDPAddr).AddrPort(), querySource, querySource}
	scanner := loopbackLAN{a, b.LocalAddr().(*net.UDPAddr).AddrPort(), netip.AddrPortFrom(owner.Addr(), LANDiscoveryPort), broadcast}
	probe, err := NewLANProbe(guest)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- serveQueries(ctx, responder, owner, 11011, 3*time.Second) }()
	peers, err := probe.scan(ctx, scanner, broadcast, 300*time.Millisecond)
	cancel()
	if e := <-done; !errors.Is(e, context.Canceled) {
		t.Fatalf("responder: %v", e)
	}
	if err != nil || len(peers) != 1 || peers[0] != netip.AddrPortFrom(owner.Addr(), 11011) {
		t.Fatalf("unexpected candidates: %v, %v", peers, err)
	}
}
