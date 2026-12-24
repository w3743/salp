package drive

import (
	"bytes"
	"context"
	"net"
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
	cA, cB := net.Pipe()
	defer cA.Close()
	defer cB.Close()
	ctx := context.Background()
	go svcA.Serve(ctx, cA)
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
	cA2, cB2 := net.Pipe()
	defer cA2.Close()
	defer cB2.Close()
	go svcA.Serve(ctx, cA2)
	saved, out, fetched, err := svcB.FetchFileFromPeer(cB2, peerRecs[0])
	if err != nil {
		t.Fatalf("pull: %v", err)
	}
	if !saved.LocalSaved || !bytes.Equal(out, payload) || fetched != len(recA.ChunkHashes) {
		t.Fatalf("pull wrong: saved=%v fetched=%d out=%d", saved.LocalSaved, fetched, len(out))
	}
	// Re-sync is idempotent: the record is now local on B.
	cA3, cB3 := net.Pipe()
	defer cA3.Close()
	defer cB3.Close()
	go svcA.Serve(ctx, cA3)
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
	cA, cB := net.Pipe()
	defer cA.Close()
	defer cB.Close()
	go svcA.Serve(context.Background(), cA)
	added, err := svcB.SyncFileTable(cB, "g1")
	if err == nil {
		t.Fatalf("sync succeeded despite wire auth rejection: added=%d", added)
	}
}
