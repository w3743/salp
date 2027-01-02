package tui

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
)

func TestDriveStreamUploadRetriesChunkAndDownloadResumesRange(t *testing.T) {
	payload := []byte("abcdefghijklmnopq") // 17 bytes, sent as 5 chunks of 4
	const chunkSize = 4
	var mu sync.Mutex
	received := map[int64]int{}
	attempted := map[int64]int{}
	retriedOnce := false
	completeBody := map[string]any{}
	downloadAttempts := 0
	rangeHeaders := []string{}
	uploadInit := map[string]any{}

	mux := http.NewServeMux()
	mux.HandleFunc("/api/desktop/drive/api/upload/stream/init", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if err := json.NewDecoder(r.Body).Decode(&uploadInit); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok": true, "upload_id": "u1", "chunk_size": chunkSize, "total_chunks": 5, "size": len(payload), "received": 0, "next_offset": 0,
		})
	})
	mux.HandleFunc("/api/desktop/drive/api/upload/stream/chunk", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		off, _ := strconv.ParseInt(r.URL.Query().Get("offset"), 10, 64)
		body, _ := io.ReadAll(r.Body)
		sum := sha256.Sum256(body)
		if r.Header.Get("X-Chunk-Sha256") != hex.EncodeToString(sum[:]) {
			http.Error(w, "chunk hash mismatch", http.StatusBadRequest)
			return
		}
		mu.Lock()
		attempted[off]++
		retryNow := off == chunkSize && !retriedOnce
		if retryNow {
			retriedOnce = true
		}
		mu.Unlock()
		if retryNow {
			http.Error(w, "temporary backend failure", http.StatusInternalServerError)
			return
		}
		mu.Lock()
		received[off]++
		mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "duplicate": false, "received": len(body), "next_offset": off + int64(len(body))})
	})
	mux.HandleFunc("/api/desktop/drive/api/upload/stream/complete", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		_ = json.NewDecoder(r.Body).Decode(&completeBody)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok": true,
			"file": DriveFile{
				FileID: "fid-1", GroupID: "g1", Name: "payload.bin", Size: int64(len(payload)), LocalSaved: true,
			},
		})
	})
	mux.HandleFunc("/api/desktop/drive/api/download/stream", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if r.URL.Query().Get("file_id") != "fid-1" || r.URL.Query().Get("group_id") != "g1" {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		mu.Lock()
		downloadAttempts++
		attempt := downloadAttempts
		rangeHeaders = append(rangeHeaders, r.Header.Get("Range"))
		mu.Unlock()
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Accept-Ranges", "bytes")
		if attempt == 1 {
			// Announce the full length but cut the connection after 8 bytes:
			// the client must keep the partial data and resume with Range.
			w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(payload[:8])
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
			// Abort the connection by panicking with ErrAbortHandler.
			panic(http.ErrAbortHandler)
		}
		w.Header().Set("Content-Range", fmt.Sprintf("bytes 8-%d/%d", len(payload)-1, len(payload)))
		w.Header().Set("Content-Length", strconv.Itoa(len(payload)-8))
		w.WriteHeader(http.StatusPartialContent)
		_, _ = w.Write(payload[8:])
	})
	mux.HandleFunc("/api/desktop/drive/api/files", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"files": []DriveFile{{FileID: "fid-1", GroupID: "g1", Name: "payload.bin", Size: int64(len(payload)), LocalSaved: true}},
		})
	})

	srv := httptest.NewServer(mux)
	defer srv.Close()
	cli, err := NewClient(srv.URL, "tok")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	src := filepath.Join(dir, "payload.bin")
	if err := os.WriteFile(src, payload, 0o600); err != nil {
		t.Fatal(err)
	}

	rec, err := cli.DriveUpload(context.Background(), "g1", src)
	if err != nil {
		t.Fatalf("DriveUpload: %v", err)
	}
	if rec.FileID != "fid-1" || rec.GroupID != "g1" || rec.Size != int64(len(payload)) {
		t.Fatalf("unexpected upload record: %+v", rec)
	}
	if uploadInit["group_id"] != "g1" || uploadInit["name"] != "payload.bin" || uploadInit["size"] != float64(len(payload)) || uploadInit["replicas"] != float64(2) {
		t.Fatalf("unexpected init body: %+v", uploadInit)
	}
	if completeBody["upload_id"] != "u1" {
		t.Fatalf("unexpected complete body: %+v", completeBody)
	}
	for i, off := range []int64{0, 4, 8, 12, 16} {
		want := 1
		if i == 1 {
			want = 2 // one injected 500 plus the successful retry
		}
		if attempted[off] != want {
			t.Fatalf("offset %d attempted %d times, want %d (all=%v)", off, attempted[off], want, attempted)
		}
		if received[off] != 1 {
			t.Fatalf("offset %d accepted %d times, want 1 (all=%v)", off, received[off], received)
		}
	}

	dest := filepath.Join(dir, "out", "payload.bin")
	dlRec, err := cli.DriveDownloadInGroup(context.Background(), "g1", "fid-1", dest)
	if err != nil {
		t.Fatalf("DriveDownloadInGroup: %v", err)
	}
	if dlRec.GroupID != "g1" || !dlRec.LocalSaved {
		t.Fatalf("unexpected download record: %+v", dlRec)
	}
	got, err := os.ReadFile(dest)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(payload) {
		t.Fatalf("downloaded %q, want %q", got, payload)
	}
	if downloadAttempts != 2 || len(rangeHeaders) != 2 || rangeHeaders[0] != "" || rangeHeaders[1] != "bytes=8-" {
		t.Fatalf("unexpected download attempts=%d ranges=%v", downloadAttempts, rangeHeaders)
	}
	if _, err := os.Stat(dest + ".salp-part"); !os.IsNotExist(err) {
		t.Fatalf("part file should be renamed away, stat err=%v", err)
	}
}

func TestDriveUploadAbortsSessionOnRejectedChunk(t *testing.T) {
	aborted := ""
	mux := http.NewServeMux()
	mux.HandleFunc("/api/desktop/drive/api/upload/stream/init", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "upload_id": "u-bad", "chunk_size": 4, "total_chunks": 2, "size": 8})
	})
	mux.HandleFunc("/api/desktop/drive/api/upload/stream/chunk", func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Query().Get("offset"), "4") && r.URL.Query().Get("offset") == "4" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"ok":false,"error":"forged chunk rejected"}`))
			return
		}
		_, _ = io.ReadAll(r.Body)
		_, _ = w.Write([]byte(`{"ok":true}`))
	})
	mux.HandleFunc("/api/desktop/drive/api/upload/stream", func(w http.ResponseWriter, r *http.Request) {
		aborted = r.URL.Query().Get("upload_id")
		_, _ = w.Write([]byte(`{"ok":true,"aborted":true}`))
	})

	srv := httptest.NewServer(mux)
	defer srv.Close()
	cli, err := NewClient(srv.URL, "tok")
	if err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(t.TempDir(), "bad.bin")
	if err := os.WriteFile(src, []byte("12345678"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := cli.DriveUpload(context.Background(), "g1", src); err == nil || !strings.Contains(err.Error(), "forged chunk rejected") {
		t.Fatalf("expected forged chunk rejection, got %v", err)
	}
	if aborted != "u-bad" {
		t.Fatalf("expected DELETE abort for u-bad, got %q", aborted)
	}
}
