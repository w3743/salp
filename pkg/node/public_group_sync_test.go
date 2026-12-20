package node

import (
	"context"
	"net"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestPublicRosterGossipConvergence(t *testing.T) {
	// Simulate three devices A (seed), B, and C on the shared public fabric.
	// B and C only dial A initially; gossip must propagate membership to all three.
	lnA, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer lnA.Close()
	lnB, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer lnB.Close()
	lnC, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer lnC.Close()

	addrMap := map[string]string{
		"100.64.1.1:8810": lnA.Addr().String(),
		"100.64.1.2:8810": lnB.Addr().String(),
		"100.64.1.3:8810": lnC.Addr().String(),
	}
	dial := func(ctx context.Context, addr string) (net.Conn, error) {
		if mapped, ok := addrMap[addr]; ok {
			addr = mapped
		}
		var d net.Dialer
		return d.DialContext(ctx, "tcp4", addr)
	}

	var gotA, gotB, gotC []string
	rA := newPublicRoster("peer-a", "100.64.1.1", PublicGroupGossipPort, func(m []string) { gotA = m })
	rB := newPublicRoster("peer-b", "100.64.1.2", PublicGroupGossipPort, func(m []string) { gotB = m })
	rC := newPublicRoster("peer-c", "100.64.1.3", PublicGroupGossipPort, func(m []string) { gotC = m })

	serve := func(ln net.Listener, r *publicRoster) {
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go r.handleConn(c)
			}
		}()
	}
	serve(lnA, rA)
	serve(lnB, rB)
	serve(lnC, rC)

	ctx := t.Context()
	if err := rB.exchangeWith(ctx, dial, "100.64.1.1:8810"); err != nil {
		t.Fatalf("B->A exchange: %v", err)
	}
	if err := rC.exchangeWith(ctx, dial, "100.64.1.1:8810"); err != nil {
		t.Fatalf("C->A exchange: %v", err)
	}
	// Second round from B pulls C learned by A.
	if err := rB.exchangeWith(ctx, dial, "100.64.1.1:8810"); err != nil {
		t.Fatalf("B->A round 2: %v", err)
	}

	want := []string{"peer-a", "peer-b", "peer-c"}
	if !slices.Equal(rA.memberIDs(), want) || !slices.Equal(rB.memberIDs(), want) || !slices.Equal(rC.memberIDs(), want) {
		t.Fatalf("roster mismatch: A=%v B=%v C=%v want=%v", rA.memberIDs(), rB.memberIDs(), rC.memberIDs(), want)
	}
	if !slices.Equal(gotA, want) || !slices.Equal(gotB, want) || !slices.Equal(gotC, want) {
		t.Fatalf("onChange mismatch: A=%v B=%v C=%v want=%v", gotA, gotB, gotC, want)
	}
}

func TestPublicRosterValidation(t *testing.T) {
	now := time.Now()
	r := newPublicRoster("self", "100.64.0.10", PublicGroupGossipPort, nil)
	r.merge(now,
		publicPeerEntry{PeerID: "self", FabricIPv4: "100.64.0.10", SeenAt: now.Unix()},
		publicPeerEntry{PeerID: "stale", FabricIPv4: "100.64.0.11", SeenAt: now.Add(-publicGroupPeerTTL - time.Minute).Unix()},
		publicPeerEntry{PeerID: "future", FabricIPv4: "100.64.0.12", SeenAt: now.Add(publicGroupMaxSkew + time.Minute).Unix()},
		publicPeerEntry{PeerID: "valid", FabricIPv4: "100.64.0.13", SeenAt: now.Unix()},
	)
	got := r.memberIDs()
	want := []string{"self", "valid"}
	if !slices.Equal(got, want) {
		t.Fatalf("expected %v, got %v", want, got)
	}
	seeds := parsePublicGroupSeeds("100.64.1.1, invalid, 127.0.0.1, 100.64.1.2:9000, 100.64.1.1", PublicGroupGossipPort)
	if strings.Join(seeds, ",") != "100.64.1.1:8810,100.64.1.2:9000" {
		t.Fatalf("unexpected seeds: %v", seeds)
	}
}
