package drive

import (
	"bytes"
	"encoding/base64"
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
}
