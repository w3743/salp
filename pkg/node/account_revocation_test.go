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
