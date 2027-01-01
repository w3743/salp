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

func TestDriveSyncFileTableTombstoneAndRestartLocalSaved(t *testing.T) {
	ctx := context.Background()
	dirB := t.TempDir()
	svcA := NewService(nil)
	svcB := NewService(nil)
	if err := svcB.ConfigureStore(dirB); err != nil {
		t.Fatalf("configure B: %v", err)
	}
	payload := bytes.Repeat([]byte("drive-tombstone-payload-"), 200)
	recA, err := svcA.StoreGroupFile("g1", "doc.txt", payload, 0)
	if err != nil {
		t.Fatal(err)
	}
	svcA.SetWireAuthorizer(groupAuthorizer(map[string]map[string]bool{"g1": {"peer-b": true}}))

	syncFromA := func(svc *Service) MergeStats {
		t.Helper()
		c, done := pipeAs(ctx, svcA, "peer-b", "peer-a")
		defer done()
		st, err := svc.SyncFileTableStats(c, "g1")
		if err != nil {
			t.Fatalf("sync: %v", err)
		}
		return st
	}

	if st := syncFromA(svcB); st.Added != 1 {
		t.Fatalf("first sync stats = %+v, want Added=1", st)
	}
	recB, ok := svcB.getRecord(recA.FileID)
	if !ok || recB.LocalSaved {
		t.Fatalf("catalog-only record after sync: ok=%v rec=%+v", ok, recB)
	}

	// Restart must preserve LocalSaved=false for a record that only exists in
	// the directory index: the old loader forced every record to true.
	svcB = NewService(nil)
	if err := svcB.ConfigureStore(dirB); err != nil {
		t.Fatalf("reload B: %v", err)
	}
	recB, ok = svcB.getRecord(recA.FileID)
	if !ok || recB.LocalSaved || recB.Deleted || recB.Name != recA.Name || recB.Size != recA.Size {
		t.Fatalf("reloaded catalog-only record wrong: ok=%v rec=%+v", ok, recB)
	}

	// Once B truly downloads the content, LocalSaved becomes true and stays
	// true across another restart.
	cPull, donePull := pipeAs(ctx, svcA, "peer-b", "peer-a")
	saved, _, _, err := svcB.FetchFileFromPeer(cPull, recB)
	donePull()
	if err != nil {
		t.Fatalf("pull: %v", err)
	}
	if !saved.LocalSaved || saved.Size != int64(len(payload)) {
		t.Fatalf("saved record wrong: %+v", saved)
	}
	svcB = NewService(nil)
	if err := svcB.ConfigureStore(dirB); err != nil {
		t.Fatalf("reload B after download: %v", err)
	}
	recB, _ = svcB.getRecord(recA.FileID)
	if !recB.LocalSaved {
		t.Fatalf("LocalSaved lost after restart: %+v", recB)
	}

	// A deletes the file: the tombstone must propagate and win over B's older
	// live record, and must survive a restart without resurrecting the file.
	if !svcA.DeleteFile(recA.FileID) {
		t.Fatal("DeleteFile on A returned false")
	}
	deletedOnA, _ := svcA.getRecord(recA.FileID)
	if st := syncFromA(svcB); st.Deleted != 1 {
		t.Fatalf("tombstone sync stats = %+v, want Deleted=1", st)
	}
	if files := svcB.ListFiles(); len(files) != 0 {
		t.Fatalf("deleted file still listed on B: %+v", files)
	}
	tomb, ok := svcB.getRecord(recA.FileID)
	if !ok || !tomb.Deleted || tomb.DeletedAt == 0 || tomb.LocalSaved || tomb.UpdatedAt < deletedOnA.UpdatedAt {
		t.Fatalf("tombstone record wrong: ok=%v rec=%+v source=%+v", ok, tomb, deletedOnA)
	}

	// Stale live metadata (older version, or equal version without the
	// tombstone flag) must not resurrect the file.
	stale := recA
	stale.UpdatedAt = tomb.UpdatedAt - 1
	svcB.mu.Lock()
	if st, changed := svcB.mergePeerRecordsLocked([]FileRecord{stale}, "g1"); changed || st != (MergeStats{}) {
		svcB.mu.Unlock()
		t.Fatalf("older live record resurrected file: stats=%+v", st)
	}
	svcB.mu.Unlock()
	tie := recA
	tie.UpdatedAt = tomb.UpdatedAt
	svcB.mu.Lock()
	if _, changed := svcB.mergePeerRecordsLocked([]FileRecord{tie}, "g1"); changed {
		svcB.mu.Unlock()
		t.Fatal("live record beat a tombstone with the same version")
	}
	svcB.mu.Unlock()

	// Tombstone stays after restart; a peer that never saw the file gets the
	// tombstone and also never lists it.
	svcB = NewService(nil)
	if err := svcB.ConfigureStore(dirB); err != nil {
		t.Fatalf("reload B after delete: %v", err)
	}
	tomb2, ok := svcB.getRecord(recA.FileID)
	if !ok || !tomb2.Deleted || tomb2.DeletedAt != tomb.DeletedAt {
		t.Fatalf("tombstone lost after restart: ok=%v rec=%+v", ok, tomb2)
	}
	if files := svcB.ListGroupFiles("g1"); len(files) != 0 {
		t.Fatalf("tombstoned file relisted after restart: %+v", files)
	}
	// A newer live record (version strictly greater) is allowed to win.
	revived := recA
	revived.UpdatedAt = tomb.UpdatedAt + 1
	revived.Name = "doc-v2.txt"
	svcB.mu.Lock()
	st, changed := svcB.mergePeerRecordsLocked([]FileRecord{revived}, "g1")
	svcB.mu.Unlock()
	if !changed || st.Added != 1 {
		t.Fatalf("newer live record did not apply: stats=%+v changed=%v", st, changed)
	}
	recB, _ = svcB.getRecord(recA.FileID)
	if recB.Deleted || recB.Name != "doc-v2.txt" || recB.LocalSaved {
		t.Fatalf("revived record wrong (must remain catalog-only without chunks): %+v", recB)
	}
}
