package drive

import "testing"

func TestDriveReplicaHealthAndRevocation(t *testing.T) {
	dir := t.TempDir()
	svc := NewService(nil)
	if err := svc.ConfigureStore(dir); err != nil {
		t.Fatalf("ConfigureStore: %v", err)
	}
	rec, err := svc.StoreGroupFile("team-r", "doc.bin", []byte("replica-payload"), 2)
	if err != nil {
		t.Fatalf("StoreGroupFile: %v", err)
	}

	// Initially 0 remote replicas -> under-replicated for target 2.
	health := svc.CheckReplicaHealth(2)
	if len(health) != 1 || !health[0].UnderReplicated || !health[0].LocalSaved || health[0].ConfirmedCount != 0 {
		t.Fatalf("expected under-replicated initially: %+v", health)
	}

	// Confirm 1 peer -> still under-replicated.
	if err := svc.MarkReplicaConfirmed(rec.FileID, "peer-B"); err != nil {
		t.Fatalf("MarkReplicaConfirmed B: %v", err)
	}
	if h := svc.CheckReplicaHealth(2); !h[0].UnderReplicated || h[0].ConfirmedCount != 1 {
		t.Fatalf("expected still under-replicated with 1/2: %+v", h)
	}

	// Confirm 2nd peer -> healthy.
	if err := svc.MarkReplicaConfirmed(rec.FileID, "peer-C"); err != nil {
		t.Fatalf("MarkReplicaConfirmed C: %v", err)
	}
	if h := svc.CheckReplicaHealth(2); h[0].UnderReplicated || h[0].ConfirmedCount != 2 {
		t.Fatalf("expected healthy with 2/2: %+v", h)
	}

	// Revoke peer-B -> persists across restart and flags under-replicated again.
	if err := svc.RevokeReplicaPeer(rec.FileID, "peer-B"); err != nil {
		t.Fatalf("RevokeReplicaPeer: %v", err)
	}
	restarted := NewService(nil)
	if err := restarted.ConfigureStore(dir); err != nil {
		t.Fatalf("restarted ConfigureStore: %v", err)
	}
	h := restarted.CheckReplicaHealth(2)
	if len(h) != 1 || !h[0].UnderReplicated || h[0].ConfirmedCount != 1 || h[0].ConfirmedPeers[0] != "peer-C" {
		t.Fatalf("expected revocation persisted across restart: %+v", h)
	}
}
