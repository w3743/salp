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
