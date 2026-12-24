package drive

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestServiceDriveChunksStreamAndHTTP(t *testing.T) {
	svc := NewService([]string{"relay-a", "relay-b", "relay-c"})
	payload := bytes.Repeat([]byte("salp-drive-block-"), 128)
	rec, err := svc.StoreFile("../unsafe:report.pdf", payload, 2)
	if err != nil {
		t.Fatal(err)
	}
	if rec.Name != "unsafe_report.pdf" || len(rec.ChunkHashes) == 0 {
		t.Fatalf("unexpected record: %+v", rec)
	}
	if len(rec.Replicas[rec.ChunkHashes[0]]) != 2 {
		t.Fatalf("expected 2 replicas, got %v", rec.Replicas)
	}
	_, got, err := svc.ReadFile(rec.FileID)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("reassemble mismatch: err=%v", err)
	}

	c1, c2 := net.Pipe()
	done := make(chan error, 1)
	go func() { done <- svc.Serve(t.Context(), c2) }()
	putResp, err := CallStream(c1, "put_chunk", "", []byte("chunk-bytes"))
	if err != nil || putResp["ok"] != true {
		t.Fatalf("put_chunk failed: %+v %v", putResp, err)
	}
	hash := putResp["hash"].(string)
	getResp, err := CallStream(c1, "get_chunk", hash, nil)
	if err != nil || getResp["ok"] != true {
		t.Fatalf("get_chunk failed: %+v %v", getResp, err)
	}
	_ = c1.Close()
	if err := <-done; err != nil {
		t.Fatalf("serve exit: %v", err)
	}

	b64 := base64.StdEncoding.EncodeToString([]byte("hello-drive-http"))
	req := httptest.NewRequest(http.MethodPost, "/p/drive/api/upload", strings.NewReader(`{"name":"note.txt","data_base64":"`+b64+`"}`))
	w := httptest.NewRecorder()
	svc.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("http upload %d: %s", w.Code, w.Body.String())
	}
	var upDoc struct {
		File FileRecord `json:"file"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &upDoc); err != nil {
		t.Fatal(err)
	}
	// Download returns original bytes.
	dlReq := httptest.NewRequest(http.MethodGet, "/p/drive/api/download?file_id="+upDoc.File.FileID, nil)
	dlW := httptest.NewRecorder()
	svc.ServeHTTP(dlW, dlReq)
	if dlW.Code != http.StatusOK {
		t.Fatalf("http download %d: %s", dlW.Code, dlW.Body.String())
	}
	var dlDoc struct {
		DataBase64 string `json:"data_base64"`
	}
	if err := json.Unmarshal(dlW.Body.Bytes(), &dlDoc); err != nil {
		t.Fatal(err)
	}
	dlBytes, err := base64.StdEncoding.DecodeString(dlDoc.DataBase64)
	if err != nil || string(dlBytes) != "hello-drive-http" {
		t.Fatalf("download mismatch: got=%q err=%v", dlBytes, err)
	}
	// Delete removes the file; subsequent download returns 404.
	delReq := httptest.NewRequest(http.MethodPost, "/p/drive/api/delete", strings.NewReader(`{"file_id":"`+upDoc.File.FileID+`"}`))
	delW := httptest.NewRecorder()
	svc.ServeHTTP(delW, delReq)
	if delW.Code != http.StatusOK {
		t.Fatalf("http delete %d: %s", delW.Code, delW.Body.String())
	}
	dlW2 := httptest.NewRecorder()
	svc.ServeHTTP(dlW2, httptest.NewRequest(http.MethodGet, "/p/drive/api/download?file_id="+upDoc.File.FileID, nil))
	if dlW2.Code != http.StatusNotFound {
		t.Fatalf("expected 404 after delete, got %d", dlW2.Code)
	}
}

func TestDriveDeleteFileSweepsOrphanChunks(t *testing.T) {
	svc := NewService(nil)
	uniqueA := bytes.Repeat([]byte("a"), 16)
	uniqueB := bytes.Repeat([]byte("b"), 16)
	recA, err := svc.StoreFile("a.txt", uniqueA, 0)
	if err != nil {
		t.Fatal(err)
	}
	recB, err := svc.StoreFile("b.txt", uniqueB, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(svc.chunks) != 2 {
		t.Fatalf("chunks = %d, want 2", len(svc.chunks))
	}
	if !svc.DeleteFile(recA.FileID) {
		t.Fatal("delete failed")
	}
	if len(svc.chunks) != 1 {
		t.Fatalf("orphan chunk not swept: chunks = %d", len(svc.chunks))
	}
	for _, h := range recB.ChunkHashes {
		if _, ok := svc.chunks[h]; !ok {
			t.Fatalf("surviving chunk lost: %s", h)
		}
	}
	// A shared chunk must survive deleting one of its referencing files.
	// (Identical content dedupes to one FileID, so model sharing directly.)
	sharedData := bytes.Repeat([]byte("s"), 16)
	extraData := bytes.Repeat([]byte("x"), 16)
	sharedHash := fmt.Sprintf("%x", sha256.Sum256(sharedData))
	extraHash := fmt.Sprintf("%x", sha256.Sum256(extraData))
	svc.chunks[sharedHash] = sharedData
	svc.chunks[extraHash] = extraData
	svc.files["f1"] = FileRecord{FileID: "f1", Name: "f1", ChunkHashes: []string{sharedHash, extraHash}}
	svc.files["f2"] = FileRecord{FileID: "f2", Name: "f2", ChunkHashes: []string{sharedHash}}
	before := len(svc.chunks)
	if !svc.DeleteFile("f1") {
		t.Fatal("delete f1 failed")
	}
	if len(svc.chunks) != before-1 {
		t.Fatalf("shared/orphan sweep wrong: %d != %d", len(svc.chunks), before-1)
	}
	if _, ok := svc.chunks[sharedHash]; !ok {
		t.Fatal("shared chunk swept despite surviving reference")
	}
	if _, ok := svc.chunks[extraHash]; ok {
		t.Fatal("orphan chunk survived")
	}
}

func TestDriveChunkQuotaEvictsOldest(t *testing.T) {
	svc := NewService(nil)
	svc.SetChunkQuota(24)
	a := bytes.Repeat([]byte("a"), 16)
	b := bytes.Repeat([]byte("b"), 16)
	recA, err := svc.StoreFile("a.txt", a, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(svc.chunks) != 1 {
		t.Fatalf("chunks = %d, want 1", len(svc.chunks))
	}
	if _, err := svc.StoreFile("b.txt", b, 0); err != nil {
		t.Fatal(err)
	}
	// 32 bytes over a 24-byte cap: the oldest chunk (a) is evicted.
	if len(svc.chunks) != 1 {
		t.Fatalf("chunks = %d, want 1 after cap eviction", len(svc.chunks))
	}
	if _, ok := svc.chunks[recA.ChunkHashes[0]]; ok {
		t.Fatal("oldest chunk survived cap eviction")
	}
	for _, rec := range svc.ListFiles() {
		for _, h := range rec.ChunkHashes {
			if _, ok := svc.chunks[h]; !ok {
				// a's record references an evicted chunk: expected under cap.
				if rec.FileID == recA.FileID {
					continue
				}
				t.Fatalf("newer chunk missing: %s", h)
			}
		}
	}
}

func TestDriveWireQuotaAndCrossGroupLabel(t *testing.T) {
	svc := NewService(nil)
	svc.SetStorageQuota(24)
	big := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte("z"), 32))
	if resp := svc.handleWire(driveWireRequest{Op: "put_chunk", Data64: big}); resp["ok"] != false {
		t.Fatalf("oversized wire chunk accepted: %v", resp)
	}
	small := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte("y"), 16))
	if resp := svc.handleWire(driveWireRequest{Op: "put_chunk", Data64: small}); resp["ok"] != true {
		t.Fatalf("in-budget wire chunk rejected: %v", resp)
	}
	if resp := svc.handleWire(driveWireRequest{Op: "list"}); resp["cross_group"] != true {
		t.Fatalf("unscoped list missing cross_group label: %v", resp)
	}
	if resp := svc.handleWire(driveWireRequest{Op: "list", GroupID: "g1"}); resp["cross_group"] != nil {
		t.Fatalf("scoped list labeled cross-group: %v", resp)
	}
}
