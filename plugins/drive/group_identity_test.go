package drive

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// twoGroupPayload spans more than one chunk so the shared-chunk retention
// logic is exercised, while staying deterministic.
func twoGroupPayload() []byte {
	payload := make([]byte, 2*DefaultChunkSize+123)
	for i := range payload {
		payload[i] = byte((i*31 + 7) % 251)
	}
	return payload
}

func TestDriveSameContentIsIndependentPerGroupAndSurvivesRestart(t *testing.T) {
	dir := t.TempDir()
	svc := NewService(nil)
	if err := svc.ConfigureStore(dir); err != nil {
		t.Fatalf("ConfigureStore: %v", err)
	}
	payload := twoGroupPayload()
	wantSum := sha256.Sum256(payload)
	wantID := hex.EncodeToString(wantSum[:])

	recG1, err := svc.StoreGroupFile("g1", "alpha.bin", payload, 0)
	if err != nil {
		t.Fatalf("store g1: %v", err)
	}
	recG2, err := svc.StoreGroupFile("g2", "beta.bin", payload, 0)
	if err != nil {
		t.Fatalf("store g2: %v", err)
	}
	if recG1.FileID != wantID || recG2.FileID != wantID {
		t.Fatalf("file ids = %s / %s, want %s", recG1.FileID, recG2.FileID, wantID)
	}

	listG1 := svc.ListGroupFiles("g1")
	listG2 := svc.ListGroupFiles("g2")
	if len(listG1) != 1 || len(listG2) != 1 {
		t.Fatalf("per-group lists wrong: g1=%+v g2=%+v", listG1, listG2)
	}
	if listG1[0].Name != "alpha.bin" || listG2[0].Name != "beta.bin" || !listG1[0].LocalSaved || !listG2[0].LocalSaved {
		t.Fatalf("directory entries leaked across groups: g1=%+v g2=%+v", listG1[0], listG2[0])
	}
	if all := svc.ListFiles(); len(all) != 2 {
		t.Fatalf("expected two group directory entries for one content hash, got %+v", all)
	}
	svc.mu.RLock()
	chunkCount := len(svc.chunks)
	svc.mu.RUnlock()
	if chunkCount != len(recG1.ChunkHashes) {
		t.Fatalf("expected chunks stored once (%d), got %d", len(recG1.ChunkHashes), chunkCount)
	}

	// A legacy group-less read must refuse to guess between the two entries.
	if _, _, err := svc.ReadFile(wantID); !errors.Is(err, errAmbiguousFile) {
		t.Fatalf("legacy ReadFile err = %v, want errAmbiguousFile", err)
	}
	if svc.DeleteFile(wantID) {
		t.Fatal("legacy DeleteFile deleted an ambiguous multi-group record")
	}
	if err := svc.MarkReplicaConfirmed(wantID, "peer-legacy"); !errors.Is(err, errAmbiguousFile) {
		t.Fatalf("legacy MarkReplicaConfirmed err = %v, want errAmbiguousFile", err)
	}

	// Replica confirmations are recorded on exactly one group's entry.
	if err := svc.MarkReplicaConfirmedInGroup("g1", wantID, "peer-b"); err != nil {
		t.Fatalf("MarkReplicaConfirmedInGroup: %v", err)
	}
	gotG1, _ := svc.getRecordInGroup("g1", wantID)
	gotG2, _ := svc.getRecordInGroup("g2", wantID)
	if len(gotG1.ConfirmedPeers) != 1 || gotG1.ConfirmedPeers[0] != "peer-b" {
		t.Fatalf("g1 confirmed peers = %+v", gotG1.ConfirmedPeers)
	}
	if len(gotG2.ConfirmedPeers) != 0 {
		t.Fatalf("g2 inherited g1 replicas = %+v", gotG2.ConfirmedPeers)
	}

	// HTTP downloads select exactly the requested group's entry.
	for _, g := range []string{"g1", "g2"} {
		rr := httptest.NewRecorder()
		svc.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/p/drive/api/download/stream?file_id="+wantID+"&group_id="+g, nil))
		if rr.Code != http.StatusOK || !bytes.Equal(rr.Body.Bytes(), payload) {
			t.Fatalf("download %s: status=%d len=%d", g, rr.Code, rr.Body.Len())
		}
	}
	for _, q := range []string{"", "&group_id=g3"} {
		rr := httptest.NewRecorder()
		svc.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/p/drive/api/download/stream?file_id="+wantID+q, nil))
		if rr.Code != http.StatusForbidden {
			t.Fatalf("ambiguous/wrong download query %q: status=%d body=%s", q, rr.Code, rr.Body.String())
		}
	}

	// Delete only g2. g1's directory entry, replicas and bytes must survive.
	body := strings.NewReader(`{"file_id":"` + wantID + `","group_id":"g2"}`)
	rr := httptest.NewRecorder()
	svc.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/p/drive/api/delete", body))
	if rr.Code != http.StatusOK {
		t.Fatalf("delete g2: status=%d body=%s", rr.Code, rr.Body.String())
	}
	if files := svc.ListGroupFiles("g2"); len(files) != 0 {
		t.Fatalf("g2 still listed after delete: %+v", files)
	}
	if _, _, err := svc.ReadFileInGroup("g2", wantID); err == nil {
		t.Fatal("deleted g2 entry still readable")
	}
	gotG1, data, err := svc.ReadFileInGroup("g1", wantID)
	if err != nil || !bytes.Equal(data, payload) {
		t.Fatalf("g1 unreadable after deleting g2: err=%v len=%d", err, len(data))
	}
	if gotG1.Name != "alpha.bin" || len(gotG1.ConfirmedPeers) != 1 {
		t.Fatalf("g1 entry mutated by g2 delete: %+v", gotG1)
	}
	for _, h := range recG1.ChunkHashes {
		if _, err := os.Stat(filepath.Join(dir, driveChunksDir, h)); err != nil {
			t.Fatalf("shared chunk %s removed with g2: %v", h, err)
		}
	}

	// Restart: the live g1 entry and the g2 tombstone both survive, with g1's
	// replica confirmation intact and g1 still downloadable.
	restarted := NewService(nil)
	if err := restarted.ConfigureStore(dir); err != nil {
		t.Fatalf("restart ConfigureStore: %v", err)
	}
	listG1 = restarted.ListGroupFiles("g1")
	if len(listG1) != 1 || listG1[0].Name != "alpha.bin" || !listG1[0].LocalSaved || len(listG1[0].ConfirmedPeers) != 1 {
		t.Fatalf("g1 entry wrong after restart: %+v", listG1)
	}
	if files := restarted.ListGroupFiles("g2"); len(files) != 0 {
		t.Fatalf("g2 tombstone lost after restart: %+v", files)
	}
	tomb, ok := restarted.getRecordInGroup("g2", wantID)
	if !ok || !tomb.Deleted || tomb.LocalSaved {
		t.Fatalf("g2 tombstone wrong after restart: ok=%v rec=%+v", ok, tomb)
	}
	if _, data, err := restarted.ReadFileInGroup("g1", wantID); err != nil || !bytes.Equal(data, payload) {
		t.Fatalf("g1 download after restart: err=%v len=%d", err, len(data))
	}
	rr = httptest.NewRecorder()
	restarted.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/p/drive/api/download/stream?file_id="+wantID+"&group_id=g2", nil))
	if rr.Code != http.StatusNotFound {
		t.Fatalf("deleted g2 after restart: status=%d body=%s", rr.Code, rr.Body.String())
	}

	// Re-uploading the same content to g2 revives only g2 and gets its own name.
	if _, err := restarted.StoreGroupFile("g2", "beta-v2.bin", payload, 0); err != nil {
		t.Fatalf("re-store g2: %v", err)
	}
	if files := restarted.ListGroupFiles("g2"); len(files) != 1 || files[0].Name != "beta-v2.bin" {
		t.Fatalf("revived g2 entry wrong: %+v", files)
	}
	if files := restarted.ListGroupFiles("g1"); len(files) != 1 || files[0].Name != "alpha.bin" {
		t.Fatalf("g1 changed when g2 was revived: %+v", files)
	}
	// The manifest is v3: both entries are stored as records keyed by group.
	rawManifest, err := os.ReadFile(filepath.Join(dir, driveManifestFile))
	if err != nil {
		t.Fatalf("read manifest: %v", err)
	}
	var disk driveManifestDisk
	if err := json.Unmarshal(rawManifest, &disk); err != nil {
		t.Fatalf("unmarshal manifest: %v", err)
	}
	if disk.Version != 3 || len(disk.Records) != 2 || disk.Files != nil {
		t.Fatalf("manifest not v3 records layout: version=%d records=%d legacy=%d", disk.Version, len(disk.Records), len(disk.Files))
	}
}

func TestDriveSameHashWireAndTableSyncAreGroupScoped(t *testing.T) {
	ctx := context.Background()
	payload := twoGroupPayload()
	id := sha256Hex(payload)
	svcA := NewService(nil)
	svcA.SetWireAuthorizer(groupAuthorizer(map[string]map[string]bool{
		"g1": {"peer-b": true},
		"g2": {"peer-b": true},
	}))
	if _, err := svcA.StoreGroupFile("g1", "g1-name.bin", payload, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := svcA.StoreGroupFile("g2", "g2-name.bin", payload, 0); err != nil {
		t.Fatal(err)
	}

	// Wire list returns only the requested group's name for the shared hash.
	for _, tc := range []struct{ group, name string }{{"g1", "g1-name.bin"}, {"g2", "g2-name.bin"}} {
		resp := svcA.handleWire(testPeerConn{peerID: "peer-b"}, driveWireRequest{Op: "list", GroupID: tc.group})
		files, ok := resp["files"].([]FileRecord)
		if resp["ok"] != true || !ok || len(files) != 1 || files[0].Name != tc.name {
			t.Fatalf("wire list %s = %+v", tc.group, resp)
		}
	}

	// Node B syncs each group's table independently and keeps both entries.
	dirB := t.TempDir()
	svcB := NewService(nil)
	if err := svcB.ConfigureStore(dirB); err != nil {
		t.Fatalf("configure B: %v", err)
	}
	syncGroup := func(g string) MergeStats {
		t.Helper()
		c, done := pipeAs(ctx, svcA, "peer-b", "peer-a")
		defer done()
		st, err := svcB.SyncFileTableStats(c, g)
		if err != nil {
			t.Fatalf("sync %s: %v", g, err)
		}
		return st
	}
	if st := syncGroup("g1"); st.Added != 1 {
		t.Fatalf("sync g1 stats = %+v", st)
	}
	if st := syncGroup("g2"); st.Added != 1 {
		t.Fatalf("sync g2 stats = %+v", st)
	}
	bG1 := svcB.ListGroupFiles("g1")
	bG2 := svcB.ListGroupFiles("g2")
	if len(bG1) != 1 || bG1[0].Name != "g1-name.bin" || bG1[0].LocalSaved {
		t.Fatalf("B g1 catalog wrong: %+v", bG1)
	}
	if len(bG2) != 1 || bG2[0].Name != "g2-name.bin" || bG2[0].LocalSaved {
		t.Fatalf("B g2 catalog wrong: %+v", bG2)
	}

	// Reload B: both catalog-only records survive as separate group entries.
	svcB = NewService(nil)
	if err := svcB.ConfigureStore(dirB); err != nil {
		t.Fatalf("reload B: %v", err)
	}
	if bG1, bG2 = svcB.ListGroupFiles("g1"), svcB.ListGroupFiles("g2"); len(bG1) != 1 || len(bG2) != 1 ||
		bG1[0].Name != "g1-name.bin" || bG2[0].Name != "g2-name.bin" || bG1[0].LocalSaved || bG2[0].LocalSaved {
		t.Fatalf("B catalogs after restart wrong: g1=%+v g2=%+v", bG1, bG2)
	}

	// A deletes g2: its wire chunk grant disappears, but g1 still serves the
	// identical content hash.
	if !svcA.DeleteFileInGroup("g2", id) {
		t.Fatal("DeleteFileInGroup g2 returned false")
	}
	respG2 := svcA.handleWire(testPeerConn{peerID: "peer-b"}, driveWireRequest{Op: "get_chunk", GroupID: "g2", Hash: bG2[0].ChunkHashes[0]})
	if respG2["ok"] == true {
		t.Fatalf("deleted g2 still serves chunks: %+v", respG2)
	}
	respG1 := svcA.handleWire(testPeerConn{peerID: "peer-b"}, driveWireRequest{Op: "get_chunk", GroupID: "g1", Hash: bG1[0].ChunkHashes[0]})
	if respG1["ok"] != true {
		t.Fatalf("g1 stopped serving shared chunks after g2 delete: %+v", respG1)
	}
	rawChunk, _ := base64.StdEncoding.DecodeString(respG1["data_b64"].(string))
	sum := sha256.Sum256(rawChunk)
	if hex.EncodeToString(sum[:]) != bG1[0].ChunkHashes[0] {
		t.Fatalf("g1 served corrupt shared chunk")
	}

	// The g2 tombstone reaches B through table sync, while g1's entry remains.
	if st := syncGroup("g2"); st.Deleted != 1 {
		t.Fatalf("sync g2 tombstone stats = %+v", st)
	}
	if files := svcB.ListGroupFiles("g2"); len(files) != 0 {
		t.Fatalf("B g2 still listed after tombstone: %+v", files)
	}
	tomb, ok := svcB.getRecordInGroup("g2", id)
	if !ok || !tomb.Deleted {
		t.Fatalf("B g2 tombstone missing: ok=%v rec=%+v", ok, tomb)
	}
	if files := svcB.ListGroupFiles("g1"); len(files) != 1 || files[0].Name != "g1-name.bin" || files[0].Deleted {
		t.Fatalf("B g1 disturbed by g2 tombstone: %+v", files)
	}

	// B pulls g1 on demand from A after the g2 deletion and verifies bytes.
	svcB.SetPeerStream(func(ctx context.Context, groupID string) ([]net.Conn, func(), error) {
		if groupID != "g1" {
			t.Fatalf("FetchFileInGroup dialed unexpected group %q", groupID)
		}
		c, done := pipeAs(ctx, svcA, "peer-b", "peer-a")
		return []net.Conn{c}, done, nil
	})
	saved, data, err := svcB.FetchFileInGroup(ctx, "g1", id)
	svcB.SetPeerStream(nil)
	if err != nil {
		t.Fatalf("fetch g1 from A: %v", err)
	}
	if saved.Name != "g1-name.bin" || saved.GroupID != "g1" || !saved.LocalSaved || !bytes.Equal(data, payload) {
		t.Fatalf("fetched g1 record/payload wrong: rec=%+v len=%d", saved, len(data))
	}
	if _, _, err := svcB.FetchFileInGroup(ctx, "g2", id); err == nil {
		t.Fatal("B resurrected deleted g2 entry via fetch")
	}
}
