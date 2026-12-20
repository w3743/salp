package drive

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestDriveReplicaHealthAndRevocation(t *testing.T) {
	dir := t.TempDir()
	svc := NewService(nil)
	if err := svc.ConfigureStore(dir); err != nil {
		t.Fatalf("ConfigureStore: %v", err)
	}
	rec, err := svc.StoreGroupFile("team-r", "doc.bin", []byte("replica-payload"), 2)
	if err != nil {
		t.Fatalf("StoreGroupFile: %v", err)
	}

	// Initially 0 remote replicas -> under-replicated for target 2.
	health := svc.CheckReplicaHealth(2)
	if len(health) != 1 || !health[0].UnderReplicated || !health[0].LocalSaved || health[0].ConfirmedCount != 0 {
		t.Fatalf("expected under-replicated initially: %+v", health)
	}

	// Confirm 1 peer -> still under-replicated.
	if err := svc.MarkReplicaConfirmed(rec.FileID, "peer-B"); err != nil {
		t.Fatalf("MarkReplicaConfirmed B: %v", err)
	}
	if h := svc.CheckReplicaHealth(2); !h[0].UnderReplicated || h[0].ConfirmedCount != 1 {
		t.Fatalf("expected still under-replicated with 1/2: %+v", h)
	}

	// Confirm 2nd peer -> healthy.
	if err := svc.MarkReplicaConfirmed(rec.FileID, "peer-C"); err != nil {
		t.Fatalf("MarkReplicaConfirmed C: %v", err)
	}
	if h := svc.CheckReplicaHealth(2); h[0].UnderReplicated || h[0].ConfirmedCount != 2 {
		t.Fatalf("expected healthy with 2/2: %+v", h)
	}

	// Revoke peer-B -> persists across restart and flags under-replicated again.
	if err := svc.RevokeReplicaPeer(rec.FileID, "peer-B"); err != nil {
		t.Fatalf("RevokeReplicaPeer: %v", err)
	}
	restarted := NewService(nil)
	if err := restarted.ConfigureStore(dir); err != nil {
		t.Fatalf("restarted ConfigureStore: %v", err)
	}
	h := restarted.CheckReplicaHealth(2)
	if len(h) != 1 || !h[0].UnderReplicated || h[0].ConfirmedCount != 1 || h[0].ConfirmedPeers[0] != "peer-C" {
		t.Fatalf("expected revocation persisted across restart: %+v", h)
	}
}

func TestDriveReplicaHealthAndRevokeHTTP(t *testing.T) {
	svc := NewService(nil)
	if err := svc.ConfigureStore(t.TempDir()); err != nil {
		t.Fatalf("ConfigureStore: %v", err)
	}
	svc.SetStorageQuota(1024)
	rec, err := svc.StoreGroupFile("team-h", "report.bin", make([]byte, 128), 2)
	if err != nil {
		t.Fatalf("StoreGroupFile: %v", err)
	}
	if err := svc.MarkReplicaConfirmed(rec.FileID, "peer-B"); err != nil {
		t.Fatalf("MarkReplicaConfirmed: %v", err)
	}

	// GET /api/health reports quota usage and under-replicated state for target=2.
	rr := httptest.NewRecorder()
	svc.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/p/drive/api/health?target=2", nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on health, got %d body=%s", rr.Code, rr.Body.String())
	}
	var resp struct {
		OK         bool            `json:"ok"`
		UsedBytes  int64           `json:"used_bytes"`
		QuotaBytes int64           `json:"quota_bytes"`
		Files      []ReplicaHealth `json:"files"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode health: %v", err)
	}
	if !resp.OK || resp.UsedBytes != 128 || resp.QuotaBytes != 1024 || len(resp.Files) != 1 || !resp.Files[0].UnderReplicated {
		t.Fatalf("unexpected health response: %+v", resp)
	}

	// POST /api/revoke_replica removes peer-B.
	body, _ := json.Marshal(map[string]string{"file_id": rec.FileID, "peer_id": "peer-B"})
	rr = httptest.NewRecorder()
	svc.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/p/drive/api/revoke_replica", bytes.NewReader(body)))
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on revoke_replica, got %d body=%s", rr.Code, rr.Body.String())
	}
	if h := svc.CheckReplicaHealth(2); h[0].ConfirmedCount != 0 {
		t.Fatalf("expected 0 confirmed replicas after revoke, got %+v", h)
	}
}
