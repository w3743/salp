package node

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/w3743/salp/pkg/transport"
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

func TestPublicLANPresenceDiscovery(t *testing.T) {
	cA, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer cA.Close()
	cB, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer cB.Close()

	rA := newPublicRoster("peer-a", "100.64.2.1", PublicGroupGossipPort, nil)
	rB := newPublicRoster("peer-b", "100.64.2.2", PublicGroupGossipPort, nil)

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	startPublicLANPresenceLoop(ctx, cA, func() []string { return []string{cB.LocalAddr().String()} }, 100*time.Millisecond, rA, nil)
	startPublicLANPresenceLoop(ctx, cB, func() []string { return []string{cA.LocalAddr().String()} }, 100*time.Millisecond, rB, nil)

	want := []string{"peer-a", "peer-b"}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if slices.Equal(rA.memberIDs(), want) && slices.Equal(rB.memberIDs(), want) {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !slices.Equal(rA.memberIDs(), want) || !slices.Equal(rB.memberIDs(), want) {
		t.Fatalf("LAN discovery did not converge: A=%v B=%v want=%v", rA.memberIDs(), rB.memberIDs(), want)
	}

	snapA := rA.snapshot(time.Now())
	if len(snapA) != 1 || snapA[0].PeerID != "peer-b" || !snapA[0].Online || snapA[0].FabricIPv4 != "100.64.2.2" || snapA[0].LANAddr != "127.0.0.1" {
		t.Fatalf("unexpected peer snapshot on A: %+v", snapA)
	}
	frameRaw, err := json.Marshal(rA.buildFrame(time.Now()))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(frameRaw), "127.0.0.1") {
		t.Fatalf("WAN gossip frame leaked LAN address: %s", string(frameRaw))
	}
}

type mockRouteFabric struct {
	loopbackOverlayBackend
	routes []string
}

func (m mockRouteFabric) RouteIPv4s(context.Context) ([]string, error) {
	return m.routes, nil
}

func TestPublicGossipCollectsFabricRoutes(t *testing.T) {
	r := newPublicRoster("peer-self", "100.64.3.1", PublicGroupGossipPort, nil)
	r.merge(time.Now(), publicPeerEntry{PeerID: "peer-known", FabricIPv4: "100.64.3.5", SeenAt: time.Now().Unix()})
	fab := borrowedFabric{
		OverlayBackend: mockRouteFabric{routes: []string{"100.64.3.1", "100.64.3.2", "192.168.1.1", "bad-ip", "100.64.3.2"}},
		ctx:            t.Context(),
	}
	got := r.collectFabricTargets(t.Context(), fab, []string{"100.64.3.9:8810"})
	want := []string{"100.64.3.9:8810", "100.64.3.2:8810", "100.64.3.5:8810"}
	if !slices.Equal(got, want) {
		t.Fatalf("collectFabricTargets mismatch: got=%v want=%v", got, want)
	}
}

func TestStatusIncludesPublicPeers(t *testing.T) {
	old := sharedFabricBackend
	sharedFabricBackend = func() transport.OverlayBackend { return loopbackOverlayBackend{} }
	t.Cleanup(func() { sharedFabricBackend = old })

	n, err := New(Config{
		Mode:               "desktop",
		DataDir:            t.TempDir(),
		Role:               "leaf",
		SharedFabricIPv4:   "100.64.4.1",
		SharedFabricListen: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close(t.Context())

	n.privateMu.Lock()
	n.initPublicRosterLocked()
	n.publicRoster.merge(time.Now(), publicPeerEntry{
		PeerID:     "peer-lan-b",
		FabricIPv4: "100.64.4.2",
		LANAddr:    "192.168.1.20",
		SeenAt:     time.Now().Unix(),
	})
	n.privateMu.Unlock()

	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/api/status", nil)
	req.RemoteAddr = "127.0.0.1:12345"
	w := httptest.NewRecorder()
	n.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("/api/status returned %d: %s", w.Code, w.Body.String())
	}
	var doc struct {
		PublicGroupMembers []string             `json:"public_group_members"`
		PublicPeers        []publicPeerSnapshot `json:"public_peers"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(doc.PublicGroupMembers, n.ident.PeerID) || !slices.Contains(doc.PublicGroupMembers, "peer-lan-b") {
		t.Fatalf("missing peers in public_group_members: %v", doc.PublicGroupMembers)
	}
	if len(doc.PublicPeers) != 1 || doc.PublicPeers[0].PeerID != "peer-lan-b" || !doc.PublicPeers[0].Online || doc.PublicPeers[0].FabricIPv4 != "100.64.4.2" || doc.PublicPeers[0].LANAddr != "192.168.1.20" {
		t.Fatalf("unexpected public_peers: %+v", doc.PublicPeers)
	}
}

func TestMergeEntriesPreservesFabricPort(t *testing.T) {
	r := newPublicRoster("self", "100.64.1.1", 0, nil)
	now := time.Now()
	_, added := r.mergeEntries(now, publicPeerEntry{
		PeerID:     "peer-a",
		FabricIPv4: "100.64.1.2",
		FabricPort: 8800,
		SeenAt:     now.Unix(),
		Trusted:    true,
	})
	if !added {
		t.Fatal("entry not added")
	}
	// A later portless observation must not drop the known port.
	r.mergeEntries(now.Add(time.Second), publicPeerEntry{
		PeerID:     "peer-a",
		FabricIPv4: "100.64.1.2",
		SeenAt:     now.Add(time.Second).Unix(),
		Trusted:    true,
	})
	r.mu.Lock()
	e := r.peers["peer-a"]
	r.mu.Unlock()
	if e.FabricPort != 8800 {
		t.Fatalf("fabric port lost on merge: %+v", e)
	}
	if got := r.publicPeerEndpoints(); len(got) != 1 || got[0] != "peer-a@100.64.1.2:8800" {
		t.Fatalf("endpoints = %v", got)
	}
}
