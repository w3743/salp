package im

import (
	"testing"

	"github.com/w3743/salp/pkg/identity"
)

func TestRevokeGroupMemberRotatesEpochAndBlocksSender(t *testing.T) {
	ownerIdent, err := identity.GenerateNodeIdentity()
	if err != nil {
		t.Fatal(err)
	}
	bobIdent, err := identity.GenerateNodeIdentity()
	if err != nil {
		t.Fatal(err)
	}
	carolIdent, err := identity.GenerateNodeIdentity()
	if err != nil {
		t.Fatal(err)
	}
	bobPriv, err := bobIdent.PrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	carolPriv, err := carolIdent.PrivateKey()
	if err != nil {
		t.Fatal(err)
	}

	svc := NewService(ownerIdent)
	g, err := svc.CreateGroup("team-sec", "Security Team")
	if err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}
	svc.mu.Lock()
	g.Members[bobIdent.PeerID] = true
	g.Members[carolIdent.PeerID] = true
	oldEpoch := g.Epoch
	oldKey := append([]byte(nil), g.EpochKey...)
	svc.mu.Unlock()

	// Before revocation, bob can send and open GRPMSG4-signed messages.
	msgBefore, err := SealGroupPayloadSigned(oldKey, "team-sec", oldEpoch, bobPriv, []byte("before-revoke"), 1700000001)
	if err != nil {
		t.Fatalf("SealGroupPayloadSigned before revoke: %v", err)
	}
	if pt, err := svc.OpenSignedGroupMessage("team-sec", bobIdent.PeerID, msgBefore); err != nil || pt != "before-revoke" {
		t.Fatalf("OpenSignedGroupMessage before revoke: pt=%q err=%v", pt, err)
	}

	// Cannot revoke public group or owner.
	if _, err := svc.RevokeGroupMember(PublicGroupID, bobIdent.PeerID); err == nil {
		t.Fatal("expected public group revocation to fail")
	}
	if _, err := svc.RevokeGroupMember("team-sec", ownerIdent.PeerID); err == nil {
		t.Fatal("expected owner revocation to fail")
	}

	// Revoke bob: epoch advances, key rotates, bob is removed.
	newEpoch, err := svc.RevokeGroupMember("team-sec", bobIdent.PeerID)
	if err != nil {
		t.Fatalf("RevokeGroupMember: %v", err)
	}
	if newEpoch != oldEpoch+1 {
		t.Fatalf("expected epoch %d, got %d", oldEpoch+1, newEpoch)
	}
	newKey, ok := svc.GroupEpochKey("team-sec", newEpoch)
	if !ok || string(newKey) == string(oldKey) {
		t.Fatal("expected rotated epoch key after revocation")
	}
	if _, ok := svc.GroupEpochKey("team-sec", oldEpoch); ok {
		t.Fatal("old epoch key must no longer be served")
	}

	// Even if revoked bob somehow obtained the new epoch key and signed with his
	// real Ed25519 key, membership enforcement must reject him.
	bobNewMsg, err := SealGroupPayloadSigned(newKey, "team-sec", newEpoch, bobPriv, []byte("after-revoke-bob"), 1700000002)
	if err != nil {
		t.Fatalf("SealGroupPayloadSigned bob after revoke: %v", err)
	}
	if _, err := svc.OpenSignedGroupMessage("team-sec", bobIdent.PeerID, bobNewMsg); err == nil {
		t.Fatal("expected revoked member bob to be rejected")
	}
	// Active member carol succeeds; old-epoch message is rejected.
	carolNewMsg, err := SealGroupPayloadSigned(newKey, "team-sec", newEpoch, carolPriv, []byte("after-revoke"), 1700000003)
	if err != nil {
		t.Fatalf("SealGroupPayloadSigned carol after revoke: %v", err)
	}
	if pt, err := svc.OpenSignedGroupMessage("team-sec", carolIdent.PeerID, carolNewMsg); err != nil || pt != "after-revoke" {
		t.Fatalf("expected carol message to open: pt=%q err=%v", pt, err)
	}
	if _, err := svc.OpenSignedGroupMessage("team-sec", bobIdent.PeerID, msgBefore); err == nil {
		t.Fatal("expected stale epoch message to be rejected")
	}
}
