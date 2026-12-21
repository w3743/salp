package node

import (
	"context"
	"encoding/json"
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestPublicLANPresenceAndOnboardingIsolation(t *testing.T) {
	now := time.Now()
	subnet := netip.MustParsePrefix("127.0.0.0/8")

	// 1. LANOnboardRegistry rejects salp-public-lan-v1 packets.
	pubBeacon, err := json.Marshal(publicLANBeacon{
		Kind:       publicGroupLANKind,
		PeerID:     "pub-peer",
		FabricIPv4: "100.64.1.9",
		SentAt:     now.Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}
	reg := NewLANOnboardRegistry("self-node")
	if ok, err := reg.Ingest("lo0", subnet, netip.MustParseAddr("127.0.0.1"), pubBeacon, now); err == nil || ok {
		t.Fatalf("expected onboarding registry to reject public LAN beacon: ok=%v err=%v", ok, err)
	}
	if len(reg.Candidates(now)) != 0 {
		t.Fatalf("expected 0 onboarding candidates, got %+v", reg.Candidates(now))
	}

	// 2. startPublicLANPresenceLoop ignores salp-lan-onboard-v1 packets.
	recv, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	sender, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		_ = recv.Close()
		t.Fatal(err)
	}
	defer sender.Close()

	roster := newPublicRoster("self-node", "100.64.1.1", PublicGroupGossipPort, nil)
	ctx, cancel := context.WithCancel(context.Background())
	startPublicLANPresenceLoop(ctx, recv, func() []string { return nil }, time.Hour, roster, nil)

	if err := sendLANOnboardBeacon(sender, recv.LocalAddr().(*net.UDPAddr), LANOnboardBeacon{
		CandidateID: "onboard-peer",
		Label:       "Guest-ARM64",
		Port:        11011,
		SentAt:      now.Unix(),
	}); err != nil {
		cancel()
		t.Fatalf("sendLANOnboardBeacon: %v", err)
	}
	time.Sleep(120 * time.Millisecond)
	cancel()

	if snap := roster.snapshot(time.Now()); len(snap) != 0 {
		t.Fatalf("public roster must ignore onboarding beacons, got %+v", snap)
	}
}
