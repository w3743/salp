package node

import (
	"testing"
	"time"

	"github.com/w3743/salp/pkg/identity"
)

func TestPublicFrameSigRoundTripAndTrust(t *testing.T) {
	identA, err := identity.GenerateNodeIdentity()
	if err != nil {
		t.Fatal(err)
	}
	rA := newPublicRoster(identA.PeerID, "100.64.0.1", PublicGroupGossipPort, nil)
	rA.setSelfKey(identA)
	now := time.Now()

	frame := rA.buildFrame(now)
	if frame.Sig == "" || frame.SenderPub == "" {
		t.Fatal("signed frame missing sig or sender pub")
	}
	if !verifyPublicFrameSig(frame.SenderPub, frame.Sig, frameCopyWithoutSig(frame), frame.PeerID) {
		t.Fatal("valid signature failed verification")
	}
	tampered := frame
	tampered.FabricIPv4 = "100.64.9.9"
	if verifyPublicFrameSig(tampered.SenderPub, tampered.Sig, frameCopyWithoutSig(tampered), tampered.PeerID) {
		t.Fatal("tampered frame verified")
	}

	// Unsigned beacon stays untrusted; signed beacon marks trusted.
	rPlain := newPublicRoster("peer-c", "100.64.0.3", PublicGroupGossipPort, nil)
	unsigned := rPlain.buildLANBeacon(now)
	if unsigned.Sig != "" {
		t.Fatal("unsigned beacon carries a sig")
	}
	if verifyPublicFrameSig(unsigned.SenderPub, unsigned.Sig, beaconCopyWithoutSig(unsigned), unsigned.PeerID) {
		t.Fatal("unsigned beacon verified")
	}
	signed := rA.buildLANBeacon(now)
	if !verifyPublicFrameSig(signed.SenderPub, signed.Sig, beaconCopyWithoutSig(signed), signed.PeerID) {
		t.Fatal("signed beacon failed verification")
	}

	recv := newPublicRoster("recv", "100.64.0.9", PublicGroupGossipPort, nil)
	recv.setSelfKey(identA)
	if _, added := recv.mergeEntries(now, publicPeerEntry{PeerID: "peer-a", SeenAt: now.Unix(), Trusted: false, SenderKey: ""}); !added {
		t.Fatal("unsigned entry not added")
	}
	recv.mergeEntries(now.Add(time.Minute), publicPeerEntry{PeerID: "peer-a", SeenAt: now.Add(time.Minute).Unix(), Trusted: true, SenderKey: signed.SenderPub})
	snap := recv.snapshot(time.Now().Add(2 * time.Minute))
	if len(snap) != 1 || !snap[0].Trusted {
		t.Fatalf("snapshot trust wrong: %+v", snap)
	}
	// Same peer_id under a different signing key: first-seen trusted wins.
	identB, err := identity.GenerateNodeIdentity()
	if err != nil {
		t.Fatal(err)
	}
	rB := newPublicRoster(identB.PeerID, "100.64.0.2", PublicGroupGossipPort, nil)
	rB.setSelfKey(identB)
	frameB := rB.buildFrame(now)
	if _, added := recv.mergeEntries(now.Add(2*time.Minute), publicPeerEntry{PeerID: "peer-a", SeenAt: now.Add(2 * time.Minute).Unix(), Trusted: true, SenderKey: frameB.SenderPub}); added {
		t.Fatal("conflict entry hijacked the trusted entry")
	}
	snap2 := recv.snapshot(time.Now().Add(3 * time.Minute))
	if len(snap2) != 1 || snap2[0].SeenAt != now.Add(time.Minute).Unix() {
		t.Fatalf("conflict hijacked trusted entry: %+v", snap2)
	}
}

func TestPublicRosterDialTargetsAndReducedFrame(t *testing.T) {
	identA, err := identity.GenerateNodeIdentity()
	if err != nil {
		t.Fatal(err)
	}
	identB, err := identity.GenerateNodeIdentity()
	if err != nil {
		t.Fatal(err)
	}
	r := newPublicRoster("self", "100.64.0.10", PublicGroupGossipPort, nil)
	r.setSelfKey(identA)
	now := time.Now()
	// Unsigned peer: discovery-only, never a dial target.
	r.mergeEntries(now, publicPeerEntry{PeerID: "peer-u", FabricIPv4: "100.64.0.11", SeenAt: now.Unix()})
	// Signed peer: trusted dial target.
	rB := newPublicRoster("peer-t", "100.64.0.12", PublicGroupGossipPort, nil)
	rB.setSelfKey(identB)
	frameB := rB.buildFrame(now)
	r.mergeEntries(now, publicPeerEntry{PeerID: "peer-t", FabricIPv4: "100.64.0.12", SeenAt: now.Unix(), Trusted: true, SenderKey: frameB.SenderPub})

	targets := r.pickTargetsTyped(4)
	if len(targets) != 1 || targets[0].FabricAddr == "" {
		t.Fatalf("dial targets wrong: %+v", targets)
	}
	reduced := r.buildFrameFor(now, false)
	if len(reduced.Peers) != 1 || reduced.Peers[0].PeerID != "self" {
		t.Fatalf("reduced frame not self-only: %+v", reduced.Peers)
	}
	full := r.buildFrame(now)
	if len(full.Peers) < 2 {
		t.Fatalf("full frame missing peers: %d", len(full.Peers))
	}
}
