package discovery

import (
	"context"
	"testing"
	"time"
)

func TestDualStackLANDiscoveryFindsIPv6AndIPv4PeersDynamically(t *testing.T) {
	foundCh := make(chan string, 4)

	dA, err := NewDualStackLANDiscovery(DualStackLANConfig{
		PeerID:         "node-A",
		IPv4ListenAddr: "127.0.0.1:0",
		IPv6ListenAddr: "[::1]:0",
		Interval:       40 * time.Millisecond,
		OnPeer: func(addr string) {
			select {
			case foundCh <- addr:
			default:
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer dA.Close()

	dB, err := NewDualStackLANDiscovery(DualStackLANConfig{
		PeerID:         "node-B",
		AdvertiseAddrs: []string{"[::]:19800"},
		IPv4ListenAddr: "127.0.0.1:0",
		IPv6ListenAddr: "[::1]:0",
		Targets:        dA.LocalAddrs(),
		Interval:       40 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer dB.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = dA.Start(ctx)
	_ = dB.Start(ctx)

	select {
	case ep := <-foundCh:
		if ep != "[::1]:19800" && ep != "127.0.0.1:19800" {
			t.Fatalf("unexpected discovered endpoint: %s", ep)
		}
	case <-ctx.Done():
		t.Fatal("timed out waiting for dynamic dual-stack LAN discovery")
	}
}
