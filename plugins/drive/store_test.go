package drive

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestDriveStore3MiBRestartAndIntegrity(t *testing.T) {
	dir := t.TempDir()
	svc := NewService([]string{"relay-1", "relay-2"})
	if err := svc.ConfigureStore(dir); err != nil {
		t.Fatalf("ConfigureStore: %v", err)
	}

	const size3MiB = 3 << 20
	payload := make([]byte, size3MiB)
	if _, err := rand.Read(payload); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	wantSum := sha256.Sum256(payload)
	wantHash := hex.EncodeToString(wantSum[:])

	rec, err := svc.StoreGroupFile("team-a", "artifact-3m.bin", payload, 2)
	if err != nil {
		t.Fatalf("StoreGroupFile: %v", err)
	}
	if rec.SHA256 != wantHash || rec.Size != size3MiB {
		t.Fatalf("unexpected record: size=%d sha=%s", rec.Size, rec.SHA256)
	}
	if !rec.LocalSaved || len(rec.ConfirmedPeers) != 0 {
		t.Fatalf("expected LocalSaved=true and ConfirmedPeers empty initially, got %+v", rec)
	}

	// First download before restart.
	_, got1, err := svc.ReadFile(rec.FileID)
	if err != nil || !bytes.Equal(got1, payload) {
		t.Fatalf("first ReadFile mismatch: err=%v len=%d", err, len(got1))
	}

	// Mark remote replica confirmed and verify separation from LocalSaved.
	if err := svc.MarkReplicaConfirmed(rec.FileID, "peer-B"); err != nil {
		t.Fatalf("MarkReplicaConfirmed: %v", err)
	}

	// Simulate process restart with a fresh Service instance.
	restarted := NewService(nil)
	if err := restarted.ConfigureStore(dir); err != nil {
		t.Fatalf("restarted ConfigureStore: %v", err)
	}
	files := restarted.ListGroupFiles("team-a")
	if len(files) != 1 || !files[0].LocalSaved || len(files[0].ConfirmedPeers) != 1 || files[0].ConfirmedPeers[0] != "peer-B" {
		t.Fatalf("unexpected files after restart: %+v", files)
	}
	// Group isolation check: team-b must not see team-a's file.
	if other := restarted.ListGroupFiles("team-b"); len(other) != 0 {
		t.Fatalf("expected group isolation for team-b, got %+v", other)
	}

	// Second download after restart must match original hash byte-for-byte.
	_, got2, err := restarted.ReadFile(rec.FileID)
	if err != nil {
		t.Fatalf("second ReadFile after restart: %v", err)
	}
	gotSum := sha256.Sum256(got2)
	if hex.EncodeToString(gotSum[:]) != wantHash || !bytes.Equal(got2, payload) {
		t.Fatalf("post-restart hash mismatch: got %x want %s", gotSum, wantHash)
	}

	// Path traversal hash in wire get_chunk must be rejected.
	restarted.SetWireAuthorizer(groupAuthorizer(map[string]map[string]bool{"team-a": {"peer-x": true}}))
	resp := restarted.handleWire(testPeerConn{peerID: "peer-x"}, driveWireRequest{Op: "get_chunk", GroupID: "team-a", Hash: "../manifest.json"})
	if resp["ok"] != false {
		t.Fatalf("expected traversal hash to fail, got %+v", resp)
	}

	// Corrupt first chunk on disk and verify ReadFile rejects it.
	if len(rec.ChunkHashes) > 0 {
		firstChunkPath := filepath.Join(dir, driveChunksDir, rec.ChunkHashes[0])
		if err := os.WriteFile(firstChunkPath, []byte("corrupted"), 0o600); err != nil {
			t.Fatalf("corrupt chunk: %v", err)
		}
		fresh := NewService(nil)
		if err := fresh.ConfigureStore(dir); err != nil {
			t.Fatalf("fresh ConfigureStore: %v", err)
		}
		if _, _, err := fresh.ReadFile(rec.FileID); err == nil {
			t.Fatal("expected corrupt chunk on disk to fail ReadFile")
		}
	}

	// Delete persists across restart.
	if !restarted.DeleteFile(rec.FileID) {
		t.Fatal("DeleteFile returned false")
	}
	afterDelete := NewService(nil)
	if err := afterDelete.ConfigureStore(dir); err != nil {
		t.Fatalf("afterDelete ConfigureStore: %v", err)
	}
	if len(afterDelete.ListFiles()) != 0 {
		t.Fatalf("expected deleted file to stay absent after restart: %+v", afterDelete.ListFiles())
	}
}

func TestDriveHTTPGroupGuardAndConfirmReplica(t *testing.T) {
	dir := t.TempDir()
	svc := NewService(nil)
	if err := svc.ConfigureStore(dir); err != nil {
		t.Fatalf("ConfigureStore: %v", err)
	}
	rec, err := svc.StoreGroupFile("priv-group", "secret.txt", []byte("private-payload"), 1)
	if err != nil {
		t.Fatalf("StoreGroupFile: %v", err)
	}

	// Missing or mismatched group_id must be denied with 403.
	rr := httptest.NewRecorder()
	svc.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/p/drive/api/download?file_id="+rec.FileID, nil))
	if rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 without group_id, got %d", rr.Code)
	}
	rr = httptest.NewRecorder()
	svc.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/p/drive/api/download?file_id="+rec.FileID+"&group_id=other", nil))
	if rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 with wrong group_id, got %d", rr.Code)
	}

	// Matching group_id succeeds.
	rr = httptest.NewRecorder()
	svc.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/p/drive/api/download?file_id="+rec.FileID+"&group_id=priv-group", nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 with matching group_id, got %d body=%s", rr.Code, rr.Body.String())
	}

	// A confirm_replica claim without a reachable holder is refused: nothing
	// is recorded just because the caller passed a peer_id.
	body, _ := json.Marshal(map[string]string{"file_id": rec.FileID, "peer_id": "peer-C"})
	rr = httptest.NewRecorder()
	svc.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/p/drive/api/confirm_replica", bytes.NewReader(body)))
	if rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 for unverifiable confirm_replica, got %d body=%s", rr.Code, rr.Body.String())
	}
	files := svc.ListGroupFiles("priv-group")
	if len(files) != 1 || !files[0].LocalSaved || len(files[0].ConfirmedPeers) != 0 {
		t.Fatalf("unverified confirm_replica must not record a peer: %+v", files)
	}
}

func TestDriveStorageQuotaGuard(t *testing.T) {
	svc := NewService(nil)
	if err := svc.ConfigureStore(t.TempDir()); err != nil {
		t.Fatalf("ConfigureStore: %v", err)
	}
	svc.SetStorageQuota(100)

	r1, err := svc.StoreGroupFile("g1", "a.bin", make([]byte, 60), 1)
	if err != nil {
		t.Fatalf("first store within quota failed: %v", err)
	}
	used, maxB := svc.StorageUsage()
	if used != 60 || maxB != 100 {
		t.Fatalf("unexpected usage: used=%d max=%d", used, maxB)
	}
	// Overflow must be rejected cleanly without changing stored files.
	if _, err := svc.StoreGroupFile("g1", "b.bin", make([]byte, 50), 1); !errors.Is(err, ErrQuotaExceeded) {
		t.Fatalf("expected ErrQuotaExceeded, got %v", err)
	}
	if len(svc.ListFiles()) != 1 {
		t.Fatalf("expected 1 file after rejected store, got %d", len(svc.ListFiles()))
	}
	// Idempotent re-store of same content succeeds within quota.
	if _, err := svc.StoreGroupFile("g1", "a-dup.bin", make([]byte, 60), 1); err != nil {
		t.Fatalf("idempotent re-store should succeed: %v", err)
	}
	// Deleting frees quota space.
	if !svc.DeleteFile(r1.FileID) {
		t.Fatal("DeleteFile returned false")
	}
	if _, err := svc.StoreGroupFile("g1", "b.bin", make([]byte, 80), 1); err != nil {
		t.Fatalf("store after delete should succeed: %v", err)
	}
}

func TestDriveWireAuthorizerAndGroupList(t *testing.T) {
	svc := NewService(nil)
	if err := svc.ConfigureStore(t.TempDir()); err != nil {
		t.Fatalf("ConfigureStore: %v", err)
	}
	rec, err := svc.StoreGroupFile("team-auth", "priv.bin", []byte("authorized-data"), 1)
	if err != nil {
		t.Fatalf("StoreGroupFile: %v", err)
	}
	_, _ = svc.StoreGroupFile("team-other", "other.bin", []byte("other-data"), 1)

	svc.SetWireAuthorizer(func(groupID, peerID string) bool {
		return groupID == "team-auth" && peerID == "peer-ok"
	})

	// Unauthorized peer rejected for list, get_chunk, and put_chunk.
	for _, op := range []string{"list", "get_chunk", "put_chunk"} {
		resp := svc.handleWire(testPeerConn{peerID: "peer-bad"}, driveWireRequest{Op: op, GroupID: "team-auth", PeerID: "peer-ok", Hash: rec.ChunkHashes[0], Data64: "eA=="})
		if resp["ok"] != false || resp["error"] != "unauthorized" {
			t.Fatalf("expected unauthorized for op=%s, got %+v", op, resp)
		}
	}

	// Authorized peer sees only team-auth files and can fetch chunk.
	listResp := svc.handleWire(testPeerConn{peerID: "peer-ok"}, driveWireRequest{Op: "list", GroupID: "team-auth"})
	files, ok := listResp["files"].([]FileRecord)
	if listResp["ok"] != true || !ok || len(files) != 1 || files[0].FileID != rec.FileID {
		t.Fatalf("unexpected authorized list response: %+v", listResp)
	}
	getResp := svc.handleWire(testPeerConn{peerID: "peer-ok"}, driveWireRequest{Op: "get_chunk", GroupID: "team-auth", Hash: rec.ChunkHashes[0]})
	if getResp["ok"] != true {
		t.Fatalf("expected authorized get_chunk to succeed, got %+v", getResp)
	}
}
