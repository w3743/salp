package mailbox

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/w3743/salp/pkg/routing"
)

type failingReplicaTransport struct {
	failPeer string
	pushed   []string
}

func (f *failingReplicaTransport) PutReplica(_ context.Context, peerID string, _ BlindEnvelope) error {
	f.pushed = append(f.pushed, peerID)
	if peerID == f.failPeer {
		return errors.New("unreachable")
	}
	return nil
}

func TestSelectTieredReplicasPriorityAndLeafExclusion(t *testing.T) {
	candidates := []ReplicaCandidate{
		{PeerID: "leaf-1", Role: routing.RoleLeaf, IsIPv6: true},
		{PeerID: "core-1", Role: routing.RoleCoreSeed, IsIPv6: true},
		{PeerID: "edge-v4", Role: routing.RoleEdgeRelay, IsIPv6: false},
		{PeerID: "edge-v6", Role: routing.RoleEdgeRelay, IsIPv6: true},
	}

	// Target 2: must choose IPv6 edge first, then IPv4 edge (never leaf or core).
	got2 := SelectTieredReplicas("env-tier-test", candidates, 2)
	want2 := []string{"edge-v6", "edge-v4"}
	if !slices.Equal(got2, want2) {
		t.Fatalf("SelectTieredReplicas(2) = %v, want %v", got2, want2)
	}

	// Target 4: fills with core fallback, still excludes leaf-1.
	got4 := SelectTieredReplicas("env-tier-test", candidates, 4)
	want4 := []string{"edge-v6", "edge-v4", "core-1"}
	if !slices.Equal(got4, want4) {
		t.Fatalf("SelectTieredReplicas(4) = %v, want %v", got4, want4)
	}
}

func TestReplicatorPartialFailureContinuesAndReports(t *testing.T) {
	store, err := NewStore("")
	if err != nil {
		t.Fatal(err)
	}
	ft := &failingReplicaTransport{failPeer: "edge-v6"}
	r := NewReplicator(store, nil, 2, ft)
	r.Candidates = []ReplicaCandidate{
		{PeerID: "edge-v6", Role: routing.RoleEdgeRelay, IsIPv6: true},
		{PeerID: "edge-v4", Role: routing.RoleEdgeRelay, IsIPv6: false},
	}
	err = r.Put(context.Background(), BlindEnvelope{SenderPubKey: []byte("sender-1"),
		EnvelopeID:      "env-partial-1",
		ProtocolID:      "/p",
		RecipientPubKey: []byte("r"),
		Ciphertext:      []byte("sealed"),
	})
	if err == nil {
		t.Fatal("expected error when one replica fails")
	}
	// Must still push to the healthy replica.
	if len(ft.pushed) != 2 || !slices.Contains(ft.pushed, "edge-v4") {
		t.Fatalf("expected push to both replicas despite one failure, got %v", ft.pushed)
	}
}
