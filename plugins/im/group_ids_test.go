package im

import (
	"reflect"
	"testing"

	"github.com/w3743/salp/pkg/identity"
)

func TestGroupIDsForPeerActiveMembershipOnly(t *testing.T) {
	ownerIdent, err := identity.GenerateNodeIdentity()
	if err != nil {
		t.Fatal(err)
	}
	svc := NewService(ownerIdent)
	if _, err := svc.CreateGroup("z-team", "Z Team"); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.CreateGroup("a-team", "A Team"); err != nil {
		t.Fatal(err)
	}
	svc.mu.Lock()
	svc.groups["z-team"].Members["peer-b"] = true
	svc.groups["a-team"].Members["peer-b"] = true
	svc.mu.Unlock()

	if got := svc.GroupIDsForPeer("peer-b"); !reflect.DeepEqual(got, []string{"a-team", "z-team"}) {
		t.Fatalf("GroupIDsForPeer(peer-b) = %v, want sorted [a-team z-team]", got)
	}
	if got := svc.GroupIDsForPeer("peer-unknown"); len(got) != 0 {
		t.Fatalf("unknown peer should have no groups, got %v", got)
	}
	if got := svc.GroupIDsForPeer("  "); got != nil {
		t.Fatalf("blank peer should return nil, got %v", got)
	}
	// Revoking removes the peer from the group list immediately.
	if _, err := svc.RevokeGroupMember("z-team", "peer-b"); err != nil {
		t.Fatalf("RevokeGroupMember: %v", err)
	}
	if got := svc.GroupIDsForPeer("peer-b"); !reflect.DeepEqual(got, []string{"a-team"}) {
		t.Fatalf("after revoke GroupIDsForPeer(peer-b) = %v, want [a-team]", got)
	}
}
