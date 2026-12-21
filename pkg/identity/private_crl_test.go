package identity

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"
)

func TestPrivateCRLSignVerifyIncludesAndApply(t *testing.T) {
	rootPub, rootPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var k1, k2, k3 [ed25519.PublicKeySize]byte
	p1, _, _ := ed25519.GenerateKey(rand.Reader)
	p2, _, _ := ed25519.GenerateKey(rand.Reader)
	p3, _, _ := ed25519.GenerateKey(rand.Reader)
	copy(k1[:], p1)
	copy(k2[:], p2)
	copy(k3[:], p3)

	// Empty baseline (seq=0, 0 keys) roundtrips.
	baseRaw, err := SignPrivateCRL("net-1", PrivateCRL{}, rootPriv)
	if err != nil {
		t.Fatalf("SignPrivateCRL baseline: %v", err)
	}
	base, err := VerifyPrivateCRL(baseRaw, "net-1", rootPub)
	if err != nil || base.Sequence != 0 || len(base.Keys) != 0 {
		t.Fatalf("VerifyPrivateCRL baseline: %+v err=%v", base, err)
	}

	// Duplicate key rejected.
	if _, err := SignPrivateCRL("net-1", PrivateCRL{Sequence: 1, Keys: [][32]byte{k1, k1}}, rootPriv); err == nil {
		t.Fatal("expected duplicate CRL key error")
	}

	// Unsorted keys are canonically sorted and searchable via Contains.
	raw1, err := SignPrivateCRL("net-1", PrivateCRL{Sequence: 1, Keys: [][32]byte{k2, k1}}, rootPriv)
	if err != nil {
		t.Fatalf("SignPrivateCRL seq 1: %v", err)
	}
	c1, err := VerifyPrivateCRL(raw1, "net-1", rootPub)
	if err != nil || c1.Sequence != 1 || !c1.Contains(k1) || !c1.Contains(k2) || c1.Contains(k3) {
		t.Fatalf("unexpected verified CRL c1: %+v err=%v", c1, err)
	}

	// Wrong network, wrong root, and tampered byte are rejected.
	if _, err := VerifyPrivateCRL(raw1, "net-2", rootPub); err == nil {
		t.Fatal("expected wrong network rejected")
	}
	if _, err := VerifyPrivateCRL(raw1, "net-1", otherPub); err == nil {
		t.Fatal("expected wrong root rejected")
	}
	tampered := append([]byte(nil), raw1...)
	tampered[len(tampered)-1] ^= 0xff
	if _, err := VerifyPrivateCRL(tampered, "net-1", rootPub); err == nil {
		t.Fatal("expected tampered CRL rejected")
	}

	// Includes accepts additive snapshot and rejects dropping a previous key.
	raw2, err := SignPrivateCRL("net-1", PrivateCRL{Sequence: 2, Keys: [][32]byte{k1, k2, k3}}, rootPriv)
	if err != nil {
		t.Fatalf("SignPrivateCRL seq 2: %v", err)
	}
	c2, err := VerifyPrivateCRL(raw2, "net-1", rootPub)
	if err != nil || !c2.Includes(c1) {
		t.Fatalf("expected c2 to include c1: err=%v", err)
	}
	rawDrop, err := SignPrivateCRL("net-1", PrivateCRL{Sequence: 3, Keys: [][32]byte{k1, k3}}, rootPriv)
	if err != nil {
		t.Fatal(err)
	}
	cDrop, err := VerifyPrivateCRL(rawDrop, "net-1", rootPub)
	if err != nil || cDrop.Includes(c2) {
		t.Fatalf("expected cDrop NOT to include c2: err=%v", err)
	}

	// ApplyPrivateCRL revokes all snapshot keys in TrustStore.
	ts := NewTrustStore(rootPub)
	ts.ApplyPrivateCRL(c1)
	if !ts.IsRevokedPeer(PeerIDFromPublic(k1[:]), k1[:]) || !ts.IsRevokedPeer(PeerIDFromPublic(k2[:]), k2[:]) {
		t.Fatal("expected k1 and k2 revoked in TrustStore")
	}
	if ts.IsRevokedPeer(PeerIDFromPublic(k3[:]), k3[:]) {
		t.Fatal("expected k3 not revoked in TrustStore")
	}
}
