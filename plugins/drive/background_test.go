package drive

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"
)

// TestPeriodicSyncMergesRemoteTableWithoutManualRefresh proves the background
// loop picks up a new file on a same-group peer on its own: no /api/refresh
// call is made, the merged record is catalog-only (LocalSaved=false), and the
// loop keeps retrying after early dial failures.
func TestPeriodicSyncMergesRemoteTableWithoutManualRefresh(t *testing.T) {
	svcA := NewService(nil)
	svcB := NewService(nil)
	if _, err := svcA.StoreGroupFile("g1", "bg.txt", []byte("background-sync-payload"), 0); err != nil {
		t.Fatal(err)
	}
	svcA.SetWireAuthorizer(groupAuthorizer(map[string]map[string]bool{"g1": {"peer-b": true}}))

	// Start with a dialer that fails: the loop must survive the error.
	svcB.SetPeerStream(func(ctx context.Context, groupID string) ([]net.Conn, func(), error) {
		return nil, nil, errors.New("peer offline")
	})
	svcB.StartPeriodicSync(15*time.Millisecond, func() []string { return []string{"g1", " g1 ", ""} })
	defer svcB.StopPeriodicSync()

	time.Sleep(60 * time.Millisecond)
	if got := svcB.ListGroupFiles("g1"); len(got) != 0 {
		t.Fatalf("expected no files while peer is offline, got %+v", got)
	}

	// Peer comes back: the next tick should merge its table.
	svcB.SetPeerStream(func(ctx context.Context, groupID string) ([]net.Conn, func(), error) {
		if groupID != "g1" {
			return nil, nil, errors.New("unexpected group")
		}
		conn, done := pipeAs(ctx, svcA, "peer-b", "peer-a")
		return []net.Conn{conn}, done, nil
	})

	deadline := time.Now().Add(3 * time.Second)
	var files []FileRecord
	for time.Now().Before(deadline) {
		files = svcB.ListGroupFiles("g1")
		if len(files) == 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if len(files) != 1 {
		t.Fatalf("background sync did not merge remote file: %+v", files)
	}
	if files[0].LocalSaved {
		t.Fatalf("catalog-only remote record must not claim LocalSaved: %+v", files[0])
	}
	if files[0].Name != "bg.txt" {
		t.Fatalf("unexpected merged record: %+v", files[0])
	}

	// Stopping the loop is idempotent and leaves the merged table intact.
	svcB.StopPeriodicSync()
	svcB.StopPeriodicSync()
	if again := svcB.ListGroupFiles("g1"); len(again) != 1 {
		t.Fatalf("stop lost merged records: %+v", again)
	}
}

func TestSyncGroupFromPeersValidation(t *testing.T) {
	svc := NewService(nil)
	if _, err := svc.SyncGroupFromPeers(context.Background(), ""); err == nil {
		t.Fatal("expected empty group to fail")
	}
	if _, err := svc.SyncGroupFromPeers(context.Background(), "g1"); err == nil {
		t.Fatal("expected missing dialer to fail")
	}
	svc.SetPeerStream(func(ctx context.Context, groupID string) ([]net.Conn, func(), error) {
		return nil, func() {}, nil
	})
	if _, err := svc.SyncGroupFromPeers(context.Background(), "g1"); err == nil {
		t.Fatal("expected zero peers to fail")
	}
	if _, err := svc.SyncGroupFromPeers(context.Background(), "g1"); err == nil {
		t.Fatal("expected zero peers to fail on second attempt")
	}
}
