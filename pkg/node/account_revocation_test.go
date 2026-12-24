package node

import (
	"testing"
	"time"

	"github.com/w3743/salp/pkg/identity"
)

func TestPublicRosterRevokedCertDropsAccountID(t *testing.T) {
	now := time.Now()
	acc, err := identity.GenerateAccount("Alice")
	if err != nil {
		t.Fatal(err)
	}
	dev, err := identity.GenerateNodeIdentity()
	if err != nil {
		t.Fatal(err)
	}
	devPub, err := dev.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	cert, err := acc.IssueDeviceCert(devPub, "Desk", 1, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	r := newPublicRoster(dev.PeerID, "100.64.0.1", PublicGroupGossipPort, nil)
	r.setSelfCert(cert)
	f1 := r.buildFrame(now)
	if len(f1.Peers) == 0 || f1.Peers[0].AccountID != acc.AccountID {
		t.Fatalf("baseline account id missing: %+v", f1.Peers)
	}
	// SALP-M8 read side: the revocation gate strips the account id.
	r.setRevokedFn(func(pid string) bool { return pid == cert.PeerID })
	f2 := r.buildFrame(now)
	if f2.Peers[0].AccountID != "" {
		t.Fatalf("revoked cert kept account id: %q", f2.Peers[0].AccountID)
	}
	s := &accountStore{revocations: []identity.DeviceRevocation{{PeerID: cert.PeerID}}}
	if !s.isRevokedDeviceLocked(cert.PeerID) {
		t.Fatal("revoked device not detected")
	}
	if s.isRevokedDeviceLocked("other-device") {
		t.Fatal("unrevoked device flagged")
	}
}

func TestAccountStoreMergeRemoteRevocations(t *testing.T) {
	acc, err := identity.GenerateAccount("acct-owner")
	if err != nil {
		t.Fatal(err)
	}
	other, err := identity.GenerateAccount("other-owner")
	if err != nil {
		t.Fatal(err)
	}
	s := &accountStore{account: acc}
	peerRec, err := acc.RevokeDevice("peer-x", 1, "test")
	if err != nil {
		t.Fatal(err)
	}
	wrong, err := other.RevokeDevice("peer-y", 1, "")
	if err != nil {
		t.Fatal(err)
	}
	// Foreign-account records are skipped.
	if n := s.mergeRemoteRevocations([]identity.DeviceRevocation{*wrong}); n != 0 {
		t.Fatalf("foreign account applied %d", n)
	}
	if n := s.mergeRemoteRevocations([]identity.DeviceRevocation{*peerRec}); n != 1 {
		t.Fatalf("first record applied %d", n)
	}
	if !s.revocationsSynced {
		t.Fatal("synced flag not set")
	}
	// Duplicates do not re-apply.
	if n := s.mergeRemoteRevocations([]identity.DeviceRevocation{*peerRec}); n != 0 {
		t.Fatalf("duplicate applied %d", n)
	}
	// Higher seq replaces; lower seq for a known peer is ignored.
	high, err := acc.RevokeDevice("peer-x", 2, "")
	if err != nil {
		t.Fatal(err)
	}
	if n := s.mergeRemoteRevocations([]identity.DeviceRevocation{*high}); n != 1 {
		t.Fatalf("higher seq applied %d", n)
	}
	low, err := acc.RevokeDevice("peer-x", 1, "")
	if err != nil {
		t.Fatal(err)
	}
	if n := s.mergeRemoteRevocations([]identity.DeviceRevocation{*low}); n != 0 {
		t.Fatalf("lower seq applied %d", n)
	}
	if len(s.revocations) != 1 || s.revocations[0].Seq != 2 {
		t.Fatalf("state = %+v", s.revocations)
	}
	// The gate keeps rejecting the revoked peer (restarted-node acceptance).
	s.mu.RLock()
	defer s.mu.RUnlock()
	if !s.isRevokedDeviceLocked("peer-x") {
		t.Fatal("revoked peer not gated after propagation")
	}
}

func TestDedupRevocationsKeepsNewestPerPeer(t *testing.T) {
	// Disk files written by older binaries can carry duplicate records for
	// one PeerID; the invariant is at most one record per peer, newest seq.
	s := &accountStore{revocations: []identity.DeviceRevocation{
		{PeerID: "a", Seq: 5},
		{PeerID: "a", Seq: 5},
		{PeerID: "b", Seq: 2},
		{PeerID: "a", Seq: 3},
	}}
	s.dedupRevocationsLocked()
	if len(s.revocations) != 2 {
		t.Fatalf("expected 2 records after dedup, got %+v", s.revocations)
	}
	if s.revocations[0].PeerID != "a" || s.revocations[0].Seq != 5 {
		t.Fatalf("wrong record 0: %+v", s.revocations[0])
	}
	if s.revocations[1].PeerID != "b" || s.revocations[1].Seq != 2 {
		t.Fatalf("wrong record 1: %+v", s.revocations[1])
	}
}
