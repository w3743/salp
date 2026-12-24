package discovery

import (
	"context"
	"encoding/json"
	"net"
	"testing"
	"time"
)

func TestGossipPeersHandleConnMergesAndReplies(t *testing.T) {
	a := NewGossipPeers("node-a", 16, nil)
	b := NewGossipPeers("node-b", 16, nil)
	a.Add("seed-1")
	reply, err := a.Message()
	if err != nil {
		t.Fatal(err)
	}
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()
	done := make(chan error, 1)
	go func() { done <- b.HandleConn(context.Background(), server, "") }()
	if _, err := client.Write(reply); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4096)
	_ = client.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, err := client.Read(buf)
	if err != nil {
		t.Fatalf("read gossip reply: %v", err)
	}
	if err := <-done; err != nil {
		t.Fatalf("handle conn: %v", err)
	}
	var msg GossipMessage
	if err := json.Unmarshal(buf[:n], &msg); err != nil {
		t.Fatal(err)
	}
	if msg.PeerID != "node-b" {
		t.Fatalf("reply peer id = %q", msg.PeerID)
	}
	// b must have merged a's seed peer.
	found := false
	for _, p := range b.Peers() {
		if p == "seed-1" {
			found = true
		}
	}
	if !found {
		t.Fatalf("b peers = %v", b.Peers())
	}
}

func TestLANDiscoveryFindsLocalPeer(t *testing.T) {
	found := make(chan string, 1)
	d2, err := NewLANDiscovery(LANConfig{
		PeerID:     "peer-b",
		ListenAddr: "127.0.0.1:0",
		OnPeer:     func(addr string) { found <- addr },
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := d2.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer d2.Close()
	d1, err := NewLANDiscovery(LANConfig{
		PeerID:        "peer-a",
		ListenAddr:    "127.0.0.1:0",
		BroadcastAddr: d2.LocalAddr(),
		Interval:      30 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := d1.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer d1.Close()
	select {
	case addr := <-found:
		if addr != d1.LocalAddr() {
			t.Fatalf("discovered %q want %q", addr, d1.LocalAddr())
		}
	case <-time.After(3 * time.Second):
		t.Fatal("LAN peer was not discovered")
	}
}
