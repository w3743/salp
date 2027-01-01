package tui

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestClientRoadmapEndpoints(t *testing.T) {
	var lastDownloadGroup string
	var lastReplicaOp, lastReplicaPeer string
	var lastDeleteGroup, lastDeleteFile string

	mux := http.NewServeMux()
	mux.HandleFunc("/api/status", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"peer_id":            "peer-self",
			"fabric_ready":       true,
			"fabric_ipv4":        "100.64.1.2",
			"fabric_listen_port": 11011,
		})
	})
	mux.HandleFunc("/api/network/nearby", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(NearbyResponse{
			ListenPort: 11011,
			Candidates: []NearbyCandidate{{
				Iface:       "wlan0",
				CandidateID: "peer-a",
				Label:       "Home-ARM64",
				Addr:        "192.168.1.42:11011",
				Port:        11011,
				LastSeen:    1766000000,
			}},
		})
	})
	mux.HandleFunc("/api/network/path", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(NetworkPathStatus{
			Mode:       "relay",
			ActiveAddr: "relay-backup:11010",
			IsPrimary:  false,
			ListenPort: 11011,
		})
	})
	mux.HandleFunc("/api/pairing/sessions", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"sessions": []PairingSessionView{{
				ID:              "sess-1",
				RequesterPeerID: "peer-new",
				SAS:             "123456",
				State:           "pending",
			}},
		})
	})
	mux.HandleFunc("/api/pairing/approve", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			SessionID string `json:"session_id"`
			SAS       string `json:"sas"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok":      true,
			"session": PairingSessionView{ID: body.SessionID, SAS: body.SAS, State: "approved"},
		})
	})
	mux.HandleFunc("/api/pairing/reject", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			SessionID string `json:"session_id"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok":      true,
			"session": PairingSessionView{ID: body.SessionID, State: "rejected"},
		})
	})
	mux.HandleFunc("/api/pairing/cancel", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			SessionID string `json:"session_id"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok":      true,
			"session": PairingSessionView{ID: body.SessionID, State: "cancelled"},
		})
	})
	mux.HandleFunc("/api/desktop/drive/api/files", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"files": []DriveFile{{
				FileID:         "f1",
				GroupID:        "team-1",
				Name:           "notes.txt",
				Size:           12,
				LocalSaved:     true,
				ConfirmedPeers: []string{"peer-b"},
			}},
		})
	})
	mux.HandleFunc("/api/desktop/drive/api/download/stream", func(w http.ResponseWriter, r *http.Request) {
		lastDownloadGroup = r.URL.Query().Get("group_id")
		_ = r.URL.Query().Get("file_id")
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write([]byte("group-secret"))
	})
	mux.HandleFunc("/api/desktop/drive/api/confirm_replica", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			FileID string `json:"file_id"`
			PeerID string `json:"peer_id"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		lastReplicaOp, lastReplicaPeer = "confirm", body.PeerID
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
	})
	mux.HandleFunc("/api/desktop/drive/api/revoke_replica", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			FileID string `json:"file_id"`
			PeerID string `json:"peer_id"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		lastReplicaOp, lastReplicaPeer = "revoke", body.PeerID
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
	})
	mux.HandleFunc("/api/desktop/drive/api/delete", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			FileID  string `json:"file_id"`
			GroupID string `json:"group_id"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		lastDeleteGroup, lastDeleteFile = body.GroupID, body.FileID
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
	})

	srv := httptest.NewServer(mux)
	defer srv.Close()

	cli, err := NewClient(srv.URL, "test-token")
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	ctx := context.Background()

	st, err := cli.Status(ctx)
	if err != nil || st.FabricListenPort != 11011 {
		t.Fatalf("expected FabricListenPort=11011, got st=%+v err=%v", st, err)
	}

	nearby, err := cli.NearbyCandidates(ctx)
	if err != nil || nearby.ListenPort != 11011 || len(nearby.Candidates) != 1 || nearby.Candidates[0].Addr != "192.168.1.42:11011" {
		t.Fatalf("unexpected nearby response: %+v err=%v", nearby, err)
	}

	files, err := cli.DriveFiles(ctx)
	if err != nil || len(files) != 1 || !files[0].LocalSaved || len(files[0].ConfirmedPeers) != 1 {
		t.Fatalf("unexpected drive files: %+v err=%v", files, err)
	}

	dest := filepath.Join(t.TempDir(), "notes.txt")
	if _, err := cli.DriveDownloadInGroup(ctx, "team-1", "f1", dest); err != nil {
		t.Fatalf("DriveDownloadInGroup: %v", err)
	}
	if lastDownloadGroup != "team-1" {
		t.Fatalf("expected group_id=team-1 in download query, got %q", lastDownloadGroup)
	}
	got, err := os.ReadFile(dest)
	if err != nil || string(got) != "group-secret" {
		t.Fatalf("unexpected downloaded content: %q err=%v", got, err)
	}

	if err := cli.DriveConfirmReplica(ctx, "f1", "peer-c"); err != nil || lastReplicaOp != "confirm" || lastReplicaPeer != "peer-c" {
		t.Fatalf("DriveConfirmReplica failed: op=%s peer=%s err=%v", lastReplicaOp, lastReplicaPeer, err)
	}
	if err := cli.DriveRevokeReplica(ctx, "f1", "peer-c"); err != nil || lastReplicaOp != "revoke" || lastReplicaPeer != "peer-c" {
		t.Fatalf("DriveRevokeReplica failed: op=%s peer=%s err=%v", lastReplicaOp, lastReplicaPeer, err)
	}
	if err := cli.DriveDeleteInGroup(ctx, "team-2", "f2"); err != nil || lastDeleteGroup != "team-2" || lastDeleteFile != "f2" {
		t.Fatalf("DriveDeleteInGroup failed: file=%q group=%q err=%v", lastDeleteFile, lastDeleteGroup, err)
	}

	pathSt, err := cli.NetworkPath(ctx)
	if err != nil || pathSt.Mode != "relay" || pathSt.ActiveAddr != "relay-backup:11010" || pathSt.IsPrimary || pathSt.ListenPort != 11011 {
		t.Fatalf("unexpected NetworkPath: %+v err=%v", pathSt, err)
	}
	sessions, err := cli.PairingSessions(ctx)
	if err != nil || len(sessions) != 1 || sessions[0].SAS != "123456" {
		t.Fatalf("unexpected PairingSessions: %+v err=%v", sessions, err)
	}
	if s, err := cli.PairingApprove(ctx, "sess-1", "123456"); err != nil || s.State != "approved" {
		t.Fatalf("PairingApprove failed: %+v err=%v", s, err)
	}
	if s, err := cli.PairingReject(ctx, "sess-1"); err != nil || s.State != "rejected" {
		t.Fatalf("PairingReject failed: %+v err=%v", s, err)
	}
	if s, err := cli.PairingCancel(ctx, "sess-1"); err != nil || s.State != "cancelled" {
		t.Fatalf("PairingCancel failed: %+v err=%v", s, err)
	}
}
