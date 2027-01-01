package drive

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func chunkHash(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func TestServiceDriveChunksStreamAndHTTP(t *testing.T) {
	svc := NewService(nil)
	svc.SetWireAuthorizer(groupAuthorizer(map[string]map[string]bool{"g1": {"peer-cli": true}}))
	if _, err := svc.StoreGroupFile("g1", "stream.bin", []byte("stream-data"), 1); err != nil {
		t.Fatalf("StoreGroupFile: %v", err)
	}
	ctx := context.Background()
	conn, done := pipeTo(ctx, svc, "peer-cli")
	defer done()

	chunk := []byte("hello-chunk")
	h := chunkHash(chunk)
	resp, err := CallStreamGroup(conn, "put_chunk", "g1", h, chunk)
	if err != nil || resp["ok"] != true || resp["hash"] != h {
		t.Fatalf("put_chunk: err=%v resp=%+v", err, resp)
	}
	resp, err = CallStreamGroup(conn, "get_chunk", "g1", h, nil)
	if err != nil || resp["ok"] != true {
		t.Fatalf("get_chunk: err=%v resp=%+v", err, resp)
	}
	raw, _ := base64.StdEncoding.DecodeString(resp["data_b64"].(string))
	if !bytes.Equal(raw, chunk) {
		t.Fatalf("get_chunk returned %q, want %q", raw, chunk)
	}
	// Unknown chunk hash is refused without leaking anything.
	resp, err = CallStreamGroup(conn, "get_chunk", "g1", chunkHash([]byte("absent")), nil)
	if err != nil || resp["ok"] != false {
		t.Fatalf("expected missing chunk to be rejected: err=%v resp=%+v", err, resp)
	}

	// HTTP upload/list/download/delete round trip.
	upload, _ := json.Marshal(map[string]any{
		"group_id":    "g1",
		"name":        "http.bin",
		"data_base64": base64.StdEncoding.EncodeToString([]byte("http-content")),
		"replicas":    1,
	})
	rr := httptest.NewRecorder()
	svc.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/p/drive/api/upload", strings.NewReader(string(upload))))
	if rr.Code != http.StatusOK {
		t.Fatalf("upload: %d %s", rr.Code, rr.Body.String())
	}
	var up struct {
		OK   bool       `json:"ok"`
		File FileRecord `json:"file"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &up); err != nil || !up.OK || !up.File.LocalSaved {
		t.Fatalf("upload response: %v %+v", err, up)
	}
	rr = httptest.NewRecorder()
	svc.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/p/drive/api/download?file_id="+up.File.FileID+"&group_id=g1", nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("download: %d %s", rr.Code, rr.Body.String())
	}
	rr = httptest.NewRecorder()
	svc.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/p/drive/api/delete", strings.NewReader(`{"file_id":"`+up.File.FileID+`"}`)))
	if rr.Code != http.StatusOK {
		t.Fatalf("delete: %d %s", rr.Code, rr.Body.String())
	}
	rr = httptest.NewRecorder()
	svc.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/p/drive/api/download?file_id="+up.File.FileID+"&group_id=g1", nil))
	if rr.Code != http.StatusNotFound {
		t.Fatalf("expected deleted file to be 404, got %d", rr.Code)
	}
}

func TestDriveDeleteFileSweepsOrphanChunks(t *testing.T) {
	svc := NewService(nil)
	// Two distinct files whose first chunk is identical: the shared chunk must
	// survive deleting the first file and disappear with the last one.
	sharedChunk := bytes.Repeat([]byte{0x5a}, DefaultChunkSize)
	file1 := append(append([]byte(nil), sharedChunk...), []byte("tail-one")...)
	file2 := append(append([]byte(nil), sharedChunk...), []byte("tail-two")...)
	f1, err := svc.StoreGroupFile("g1", "one.bin", file1, 1)
	if err != nil {
		t.Fatal(err)
	}
	f2, err := svc.StoreGroupFile("g1", "two.bin", file2, 1)
	if err != nil {
		t.Fatal(err)
	}
	if f1.FileID == f2.FileID {
		t.Fatal("test files must have distinct content hashes")
	}
	svc.mu.RLock()
	before := len(svc.chunks)
	svc.mu.RUnlock()
	if before != 3 {
		t.Fatalf("expected 3 unique chunks (shared + two tails), got %d", before)
	}
	if !svc.DeleteFile(f1.FileID) {
		t.Fatal("DeleteFile returned false")
	}
	// Deleting the first file must not drop a chunk the second still needs.
	if _, _, err := svc.ReadFile(f1.FileID); err == nil {
		t.Fatal("deleted file must not be readable")
	}
	if _, data, err := svc.ReadFile(f2.FileID); err != nil || !bytes.Equal(data, file2) {
		t.Fatalf("second file unreadable after deleting the first: %v", err)
	}
	svc.mu.RLock()
	mid := len(svc.chunks)
	svc.mu.RUnlock()
	if mid != 2 {
		t.Fatalf("expected shared chunk + second tail to remain, got %d chunks", mid)
	}
	// Deleting the last reference sweeps the chunk from memory.
	if !svc.DeleteFile(f2.FileID) {
		t.Fatal("DeleteFile(second) returned false")
	}
	svc.mu.RLock()
	left := len(svc.chunks)
	svc.mu.RUnlock()
	if left != 0 {
		t.Fatalf("orphan chunks left after deleting the last file: %d", left)
	}
}

// hashOfData returns the FileID of the named live file, or "" when absent.
func hashOfData(svc *Service, name string) string {
	for _, f := range svc.ListFiles() {
		if f.Name == name {
			return f.FileID
		}
	}
	return ""
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func TestDriveChunkQuotaEvictsOldest(t *testing.T) {
	svc := NewService(nil)
	svc.SetChunkQuota(64)
	a := bytes.Repeat([]byte("a"), 40)
	b := bytes.Repeat([]byte("b"), 40)
	ra, err := svc.StoreGroupFile("g1", "a.bin", a, 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.StoreGroupFile("g1", "b.bin", b, 1); err != nil {
		t.Fatal(err)
	}
	if _, _, err := svc.ReadFile(ra.FileID); err == nil {
		t.Fatal("expected the oldest chunk to be evicted by the chunk quota")
	}
	rb, data, err := svc.ReadFile(hashOfData(svc, "b.bin"))
	if err != nil || !bytes.Equal(data, b) {
		t.Fatalf("newest file must stay readable: %v", err)
	}
	if rb.LocalSaved != true {
		t.Fatalf("newest record should still be marked local: %+v", rb)
	}
}

func TestDriveWireAuthAndGroupIsolation(t *testing.T) {
	svc := NewService(nil)
	svc.SetWireAuthorizer(groupAuthorizer(map[string]map[string]bool{
		"team-a": {"peer-ok": true},
		"team-b": {"peer-ok": true},
	}))
	if _, err := svc.StoreGroupFile("team-a", "a.bin", []byte("alpha-data"), 1); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.StoreGroupFile("team-b", "b.bin", []byte("bravo-data"), 1); err != nil {
		t.Fatal(err)
	}
	okConn := testPeerConn{peerID: "peer-ok"}
	badConn := testPeerConn{peerID: "peer-evil"}

	// No authorizer configured: every op is rejected.
	bare := NewService(nil)
	resp := bare.handleWire(okConn, driveWireRequest{Op: "list", GroupID: "team-a"})
	if resp["ok"] != false || !strings.Contains(resp["error"].(string), "not configured") {
		t.Fatalf("expected missing authorizer rejection, got %+v", resp)
	}
	// Missing group id is rejected even for an authorized peer.
	resp = svc.handleWire(okConn, driveWireRequest{Op: "list"})
	if resp["ok"] != false || !strings.Contains(resp["error"].(string), "group_id") {
		t.Fatalf("expected group_id requirement, got %+v", resp)
	}
	// Missing connection identity is rejected.
	resp = svc.handleWire(testPeerConn{}, driveWireRequest{Op: "list", GroupID: "team-a"})
	if resp["ok"] != false || !strings.Contains(resp["error"].(string), "peer identity") {
		t.Fatalf("expected peer identity requirement, got %+v", resp)
	}
	// Unauthorized C is rejected for list/get_chunk/put_chunk/has_chunks even
	// when it claims a valid group and asserts another peer id in the payload.
	chunkB := []byte("pushed-by-c")
	for _, op := range []string{"list", "get_chunk", "put_chunk", "has_chunks"} {
		req := driveWireRequest{Op: op, GroupID: "team-a", PeerID: "peer-ok", Hash: chunkHash([]byte("alpha-data")), Data64: base64.StdEncoding.EncodeToString(chunkB), Hashes: []string{chunkHash(chunkB)}}
		resp = svc.handleWire(badConn, req)
		if resp["ok"] != false || resp["error"] != "unauthorized" {
			t.Fatalf("op %s: expected unauthorized, got %+v", op, resp)
		}
	}
	// The forged push must not have stored anything.
	if _, ok := svc.chunks[chunkHash(chunkB)]; ok {
		t.Fatal("unauthorized put_chunk stored a chunk")
	}

	// Authorized peer lists only its group's files.
	resp = svc.handleWire(okConn, driveWireRequest{Op: "list", GroupID: "team-a"})
	files, _ := resp["files"].([]FileRecord)
	if resp["ok"] != true || len(files) != 1 || files[0].Name != "a.bin" {
		t.Fatalf("unexpected team-a list: %+v", resp)
	}
	resp = svc.handleWire(okConn, driveWireRequest{Op: "list", GroupID: "team-b"})
	files, _ = resp["files"].([]FileRecord)
	if resp["ok"] != true || len(files) != 1 || files[0].Name != "b.bin" {
		t.Fatalf("unexpected team-b list: %+v", resp)
	}

	// Cross-group chunk read: a team-b chunk is not reachable via team-a.
	bFiles := svc.ListGroupFiles("team-b")
	resp = svc.handleWire(okConn, driveWireRequest{Op: "get_chunk", GroupID: "team-a", Hash: bFiles[0].ChunkHashes[0]})
	if resp["ok"] != false {
		t.Fatalf("cross-group get_chunk must be rejected, got %+v", resp)
	}
	// Same-group chunk read works.
	resp = svc.handleWire(okConn, driveWireRequest{Op: "get_chunk", GroupID: "team-b", Hash: bFiles[0].ChunkHashes[0]})
	if resp["ok"] != true {
		t.Fatalf("same-group get_chunk should work, got %+v", resp)
	}
	// A chunk pushed for team-a is owned by team-a only.
	onlyA := []byte("team-a-only-chunk")
	sumA := chunkHash(onlyA)
	resp = svc.handleWire(okConn, driveWireRequest{Op: "put_chunk", GroupID: "team-a", Hash: sumA, Data64: base64.StdEncoding.EncodeToString(onlyA)})
	if resp["ok"] != true {
		t.Fatalf("put_chunk team-a: %+v", resp)
	}
	if resp = svc.handleWire(okConn, driveWireRequest{Op: "get_chunk", GroupID: "team-b", Hash: sumA}); resp["ok"] != false {
		t.Fatalf("chunk pushed for team-a leaked into team-b: %+v", resp)
	}
	if resp = svc.handleWire(okConn, driveWireRequest{Op: "get_chunk", GroupID: "team-a", Hash: sumA}); resp["ok"] != true {
		t.Fatalf("team-a cannot read its own pushed chunk: %+v", resp)
	}
}

func TestDriveWireRejectsForgedChunks(t *testing.T) {
	svc := NewService(nil)
	svc.SetWireAuthorizer(groupAuthorizer(map[string]map[string]bool{"g1": {"peer-ok": true}}))
	okConn := testPeerConn{peerID: "peer-ok"}
	data := []byte("legit chunk body")
	good := chunkHash(data)

	// Hash does not match the bytes.
	resp := svc.handleWire(okConn, driveWireRequest{Op: "put_chunk", GroupID: "g1", Hash: chunkHash([]byte("other")), Data64: base64.StdEncoding.EncodeToString(data)})
	if resp["ok"] != false || resp["error"] != "chunk hash mismatch" {
		t.Fatalf("expected hash mismatch rejection, got %+v", resp)
	}
	// Malformed hash.
	resp = svc.handleWire(okConn, driveWireRequest{Op: "put_chunk", GroupID: "g1", Hash: "not-a-hash", Data64: base64.StdEncoding.EncodeToString(data)})
	if resp["ok"] != false || resp["error"] != "invalid chunk hash" {
		t.Fatalf("expected invalid hash rejection, got %+v", resp)
	}
	// Empty payload.
	resp = svc.handleWire(okConn, driveWireRequest{Op: "put_chunk", GroupID: "g1", Hash: good, Data64: ""})
	if resp["ok"] != false || resp["error"] != "invalid chunk data" {
		t.Fatalf("expected empty payload rejection, got %+v", resp)
	}
	if len(svc.chunks) != 0 {
		t.Fatalf("rejected pushes must not store chunks: %d", len(svc.chunks))
	}
	// Traversal hash on get_chunk.
	resp = svc.handleWire(okConn, driveWireRequest{Op: "get_chunk", GroupID: "g1", Hash: "../manifest.json"})
	if resp["ok"] != false || resp["error"] != "invalid hash" {
		t.Fatalf("expected traversal hash rejection, got %+v", resp)
	}
	// Valid push then has_chunks reports it held for that group only.
	resp = svc.handleWire(okConn, driveWireRequest{Op: "put_chunk", GroupID: "g1", Hash: good, Data64: base64.StdEncoding.EncodeToString(data)})
	if resp["ok"] != true {
		t.Fatalf("valid put_chunk failed: %+v", resp)
	}
	heldResp := svc.handleWire(okConn, driveWireRequest{Op: "has_chunks", GroupID: "g1", Hashes: []string{good, chunkHash([]byte("nope"))}})
	held, _ := heldResp["held"].([]string)
	missing, _ := heldResp["missing"].([]string)
	if heldResp["ok"] != true || len(held) != 1 || held[0] != good || len(missing) != 1 {
		t.Fatalf("unexpected has_chunks response: %+v", heldResp)
	}
}

// chunked3MiB returns a deterministic pseudo-random 3 MiB payload.
func chunked3MiB(seed byte) []byte {
	out := make([]byte, 3<<20)
	x := uint64(seed) + 0x9e3779b97f4a7c15
	for i := range out {
		x ^= x << 13
		x ^= x >> 7
		x ^= x << 17
		out[i] = byte(x >> 24)
	}
	return out
}
