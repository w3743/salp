package drive

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestDriveHTTPUploadRestartListConfirmAndDownload(t *testing.T) {
	dir := t.TempDir()
	svc1 := NewService(nil)
	if err := svc1.ConfigureStore(dir); err != nil {
		t.Fatalf("svc1 ConfigureStore: %v", err)
	}

	payload := []byte("end-to-end-drive-http-payload")
	uploadBody, _ := json.Marshal(map[string]any{
		"group_id":    "team-e2e",
		"name":        "e2e.txt",
		"data_base64": base64.StdEncoding.EncodeToString(payload),
		"replicas":    2,
	})
	rr := httptest.NewRecorder()
	svc1.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/p/drive/api/upload", bytes.NewReader(uploadBody)))
	if rr.Code != http.StatusOK {
		t.Fatalf("upload failed: code=%d body=%s", rr.Code, rr.Body.String())
	}
	var upResp struct {
		OK   bool       `json:"ok"`
		File FileRecord `json:"file"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &upResp); err != nil || !upResp.OK || !upResp.File.LocalSaved {
		t.Fatalf("unexpected upload response: err=%v resp=%+v", err, upResp)
	}

	// Simulate full service restart with the same store directory.
	svc2 := NewService(nil)
	if err := svc2.ConfigureStore(dir); err != nil {
		t.Fatalf("svc2 ConfigureStore: %v", err)
	}

	// Confirm remote replica after restart. The holder must be reachable in
	// the same group and must actually serve every chunk; a claimed peer_id
	// alone is not enough. The restart preserved the local record.
	holder := NewService(nil)
	holder.SetWireAuthorizer(groupAuthorizer(map[string]map[string]bool{"team-e2e": {"peer-holder": true}}))
	if _, err := holder.StoreGroupFile("team-e2e", "e2e.txt", payload, 2); err != nil {
		t.Fatalf("holder store: %v", err)
	}
	svc2.SetPeerStream(func(ctx context.Context, groupID string) ([]net.Conn, func(), error) {
		if groupID != "team-e2e" {
			return nil, nil, fmt.Errorf("unexpected group %q", groupID)
		}
		c, done := pipeAs(ctx, holder, "peer-holder", "peer-r1")
		return []net.Conn{c}, done, nil
	})
	confBody, _ := json.Marshal(map[string]string{"file_id": upResp.File.FileID, "peer_id": "peer-r1"})
	rr = httptest.NewRecorder()
	svc2.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/p/drive/api/confirm_replica", bytes.NewReader(confBody)))
	if rr.Code != http.StatusOK {
		t.Fatalf("confirm_replica failed: code=%d body=%s", rr.Code, rr.Body.String())
	}

	// List verifies local_saved and confirmed_peers persisted.
	rr = httptest.NewRecorder()
	svc2.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/p/drive/api/files?group_id=team-e2e", nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("list failed: code=%d body=%s", rr.Code, rr.Body.String())
	}
	var listResp struct {
		Files []FileRecord `json:"files"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &listResp); err != nil || len(listResp.Files) != 1 {
		t.Fatalf("unexpected list response: err=%v body=%s", err, rr.Body.String())
	}
	f := listResp.Files[0]
	if !f.LocalSaved || len(f.ConfirmedPeers) != 1 || f.ConfirmedPeers[0] != "peer-r1" {
		t.Fatalf("unexpected replica metadata after restart: %+v", f)
	}

	// Missing or mismatched group_id returns 403.
	for _, q := range []string{"/p/drive/api/download?file_id=" + f.FileID, "/p/drive/api/download?file_id=" + f.FileID + "&group_id=other"} {
		rr = httptest.NewRecorder()
		svc2.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, q, nil))
		if rr.Code != http.StatusForbidden {
			t.Fatalf("expected 403 for %s, got %d", q, rr.Code)
		}
	}

	// Matching group_id downloads exact payload bytes.
	rr = httptest.NewRecorder()
	svc2.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/p/drive/api/download?file_id="+f.FileID+"&group_id=team-e2e", nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("download failed: code=%d body=%s", rr.Code, rr.Body.String())
	}
	var dlResp struct {
		DataBase64 string `json:"data_base64"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &dlResp); err != nil {
		t.Fatalf("decode download: %v", err)
	}
	got, err := base64.StdEncoding.DecodeString(dlResp.DataBase64)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("downloaded payload mismatch: err=%v got=%q", err, got)
	}
}
