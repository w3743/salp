package drive

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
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
