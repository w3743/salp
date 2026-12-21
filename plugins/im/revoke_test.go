package im

import "testing"

func TestRevokeGroupMemberRotatesEpochAndBlocksSender(t *testing.T) {
	svc := NewService(nil)
	g, err := svc.CreateGroup("team-sec", "Security Team")
	if err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}
	svc.mu.Lock()
	g.OwnerID = "owner"
	g.Members["owner"] = true
	g.Members["bob"] = true
	g.Members["carol"] = true
	oldEpoch := g.Epoch
	oldKey := append([]byte(nil), g.EpochKey...)
	svc.mu.Unlock()

	// Before revocation, bob can send and open messages.
	ep, ctBefore, err := svc.SealGroupMessage("team-sec", "bob", "before-revoke")
	if err != nil || ep != oldEpoch {
		t.Fatalf("SealGroupMessage before revoke: ep=%d err=%v", ep, err)
	}
	if pt, err := svc.OpenGroupMessage("team-sec", ep, "bob", ctBefore); err != nil || pt != "before-revoke" {
		t.Fatalf("OpenGroupMessage before revoke: pt=%q err=%v", pt, err)
	}

	// Cannot revoke public group or owner.
	if _, err := svc.RevokeGroupMember(PublicGroupID, "bob"); err == nil {
		t.Fatal("expected public group revocation to fail")
	}
	if _, err := svc.RevokeGroupMember("team-sec", "owner"); err == nil {
		t.Fatal("expected owner revocation to fail")
	}

	// Revoke bob: epoch advances, key rotates, bob is removed.
	newEpoch, err := svc.RevokeGroupMember("team-sec", "bob")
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

	// Messages from revoked bob are rejected even with the new epoch ciphertext.
	_, ctNew, err := svc.SealGroupMessage("team-sec", "carol", "after-revoke")
	if err != nil {
		t.Fatalf("SealGroupMessage after revoke: %v", err)
	}
	if _, err := svc.OpenGroupMessage("team-sec", newEpoch, "bob", ctNew); err == nil {
		t.Fatal("expected revoked member bob to be rejected")
	}
	// Active member carol succeeds; old-epoch ciphertext is rejected.
	if pt, err := svc.OpenGroupMessage("team-sec", newEpoch, "carol", ctNew); err != nil || pt != "after-revoke" {
		t.Fatalf("expected carol message to open: pt=%q err=%v", pt, err)
	}
	if _, err := svc.OpenGroupMessage("team-sec", oldEpoch, "carol", ctBefore); err == nil {
		t.Fatal("expected stale epoch message to be rejected")
	}
}
