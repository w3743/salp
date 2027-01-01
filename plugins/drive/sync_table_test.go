package drive

import (
	"bytes"
	"context"
	"testing"
)

func TestDriveSyncFileTableAndChunkedPull(t *testing.T) {
	svcA := NewService(nil)
	svcB := NewService(nil)
	payload := bytes.Repeat([]byte("drive-sync-payload-"), 50)
	recA, err := svcA.StoreGroupFile("g1", "a.txt", payload, 0)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	svcA.SetWireAuthorizer(groupAuthorizer(map[string]map[string]bool{"g1": {"peer-b": true}}))
	cB, done1 := pipeAs(ctx, svcA, "peer-b", "peer-a")
	defer done1()
	added, err := svcB.SyncFileTable(cB, "g1")
	if err != nil {
		t.Fatalf("sync: %v", err)
	}
	if added != 1 {
		t.Fatalf("added = %d, want 1", added)
	}
	peerRecs := svcB.ListFiles()
	if len(peerRecs) != 1 || peerRecs[0].FileID != recA.FileID || peerRecs[0].LocalSaved {
		t.Fatalf("peer table wrong: %+v", peerRecs)
	}
	// Chunked pull over a second connection served by A.
	cB2, done2 := pipeAs(ctx, svcA, "peer-b", "peer-a")
	defer done2()
	saved, out, fetched, err := svcB.FetchFileFromPeer(cB2, peerRecs[0])
	if err != nil {
		t.Fatalf("pull: %v", err)
	}
	if !saved.LocalSaved || !bytes.Equal(out, payload) || fetched != len(recA.ChunkHashes) {
		t.Fatalf("pull wrong: saved=%v fetched=%d out=%d", saved.LocalSaved, fetched, len(out))
	}
	// Re-sync is idempotent: the record is now local on B.
	cB3, done3 := pipeAs(ctx, svcA, "peer-b", "peer-a")
	defer done3()
	added, err = svcB.SyncFileTable(cB3, "g1")
	if err != nil {
		t.Fatalf("re-sync: %v", err)
	}
	if added != 0 {
		t.Fatalf("re-sync added = %d, want 0", added)
	}
}

func TestDriveSyncFileTableWireAuth(t *testing.T) {
	svcA := NewService(nil)
	svcB := NewService(nil)
	svcA.SetWireAuthorizer(func(groupID, peerID string) bool { return false })
	svcA.StoreGroupFile("g1", "a.txt", []byte("payload"), 0)
	cB, done := pipeAs(context.Background(), svcA, "peer-b", "peer-a")
	defer done()
	added, err := svcB.SyncFileTable(cB, "g1")
	if err == nil {
		t.Fatalf("sync succeeded despite wire auth rejection: added=%d", added)
	}
}
