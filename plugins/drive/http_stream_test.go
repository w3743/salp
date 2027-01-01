package drive

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func streamDo(svc *Service, method, target string, body []byte, headers map[string]string) *httptest.ResponseRecorder {
	var rd *bytes.Reader
	if body == nil {
		rd = bytes.NewReader(nil)
	} else {
		rd = bytes.NewReader(body)
	}
	r := httptest.NewRequest(method, "/p/drive"+target, rd)
	for k, v := range headers {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	svc.ServeHTTP(w, r)
	return w
}

type streamInitResp struct {
	OK          bool   `json:"ok"`
	UploadID    string `json:"upload_id"`
	ChunkSize   int    `json:"chunk_size"`
	TotalChunks int    `json:"total_chunks"`
}

func mustStreamInit(t *testing.T, svc *Service, group, name string, data []byte, sha string, replicas int) streamInitResp {
	t.Helper()
	body, _ := json.Marshal(map[string]any{
		"group_id": group, "name": name, "size": len(data), "sha256": sha, "replicas": replicas,
	})
	w := streamDo(svc, http.MethodPost, "/api/upload/stream/init", body, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("init: %d %s", w.Code, w.Body.String())
	}
	var out streamInitResp
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if !out.OK || out.UploadID == "" || out.ChunkSize != DefaultChunkSize {
		t.Fatalf("bad init response: %+v", out)
	}
	return out
}

func mustStreamUploadAll(t *testing.T, svc *Service, id string, data []byte) {
	t.Helper()
	for off := 0; off < len(data); off += DefaultChunkSize {
		end := off + DefaultChunkSize
		if end > len(data) {
			end = len(data)
		}
		w := streamDo(svc, http.MethodPut, fmt.Sprintf("/api/upload/stream/chunk?upload_id=%s&offset=%d", id, off), data[off:end], nil)
		if w.Code != http.StatusOK {
			t.Fatalf("chunk at %d: %d %s", off, w.Code, w.Body.String())
		}
	}
}

func TestStreamUploadDownloadResumeAndRestart(t *testing.T) {
	dir := t.TempDir()
	svc := NewService(nil)
	if err := svc.ConfigureStore(dir); err != nil {
		t.Fatal(err)
	}
	// > 3 MiB and not a chunk multiple: four chunks, the last one short.
	size := 3<<20 + 12345
	data := make([]byte, size)
	if _, err := rand.Read(data); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	wantHash := hex.EncodeToString(sum[:])

	init := mustStreamInit(t, svc, "g1", "big.bin", data, wantHash, 0)
	if init.TotalChunks != 4 {
		t.Fatalf("total_chunks = %d, want 4", init.TotalChunks)
	}
	id := init.UploadID

	chunk := func(i int) []byte {
		off := i * DefaultChunkSize
		end := off + DefaultChunkSize
		if end > len(data) {
			end = len(data)
		}
		return data[off:end]
	}
	putChunk := func(i int, payload []byte, shaHeader string) *httptest.ResponseRecorder {
		hdrs := map[string]string{}
		if shaHeader != "" {
			hdrs["X-Chunk-Sha256"] = shaHeader
		}
		return streamDo(svc, http.MethodPut, fmt.Sprintf("/api/upload/stream/chunk?upload_id=%s&offset=%d", id, i*DefaultChunkSize), payload, hdrs)
	}

	// Wrong chunk hash header is rejected without touching session state.
	badSum := sha256.Sum256([]byte("not-the-chunk"))
	if w := putChunk(0, chunk(0), hex.EncodeToString(badSum[:])); w.Code != http.StatusBadRequest {
		t.Fatalf("wrong chunk sha header: %d %s", w.Code, w.Body.String())
	}
	// Out-of-order chunk is rejected with the expected offset.
	if w := putChunk(2, chunk(2), ""); w.Code != http.StatusConflict {
		t.Fatalf("out-of-order chunk: %d %s", w.Code, w.Body.String())
	}
	// Chunk 0 accepted, exact retry is idempotent, different bytes at same
	// offset are refused.
	if w := putChunk(0, chunk(0), ""); w.Code != http.StatusOK {
		t.Fatalf("chunk0: %d %s", w.Code, w.Body.String())
	}
	w := putChunk(0, chunk(0), "")
	if w.Code != http.StatusOK || !bytes.Contains(w.Body.Bytes(), []byte(`"duplicate":true`)) {
		t.Fatalf("duplicate chunk0: %d %s", w.Code, w.Body.String())
	}
	if w := putChunk(0, bytes.Repeat([]byte{7}, DefaultChunkSize), ""); w.Code != http.StatusConflict {
		t.Fatalf("conflicting chunk0: %d %s", w.Code, w.Body.String())
	}
	// Status allows a client to resume from next_offset.
	w = streamDo(svc, http.MethodGet, "/api/upload/stream/status?upload_id="+id, nil, nil)
	if w.Code != http.StatusOK || !bytes.Contains(w.Body.Bytes(), []byte(`"received":1048576`)) {
		t.Fatalf("status after chunk0: %d %s", w.Code, w.Body.String())
	}
	// Complete before all chunks is refused.
	if w := streamDo(svc, http.MethodPost, "/api/upload/stream/complete", []byte(`{"upload_id":"`+id+`"}`), nil); w.Code != http.StatusConflict {
		t.Fatalf("premature complete: %d %s", w.Code, w.Body.String())
	}
	// Resume: send remaining chunks.
	for i := 1; i < init.TotalChunks; i++ {
		if w := putChunk(i, chunk(i), ""); w.Code != http.StatusOK {
			t.Fatalf("chunk%d: %d %s", i, w.Code, w.Body.String())
		}
	}
	w = streamDo(svc, http.MethodGet, "/api/upload/stream/status?upload_id="+id, nil, nil)
	if w.Code != http.StatusOK || !bytes.Contains(w.Body.Bytes(), []byte(`"complete":true`)) {
		t.Fatalf("status after all chunks: %d %s", w.Code, w.Body.String())
	}
	// Complete verifies the whole-file SHA-256 and stores the record.
	w = streamDo(svc, http.MethodPost, "/api/upload/stream/complete", []byte(`{"upload_id":"`+id+`"}`), nil)
	if w.Code != http.StatusOK {
		t.Fatalf("complete: %d %s", w.Code, w.Body.String())
	}
	var done struct {
		OK   bool       `json:"ok"`
		File FileRecord `json:"file"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &done); err != nil {
		t.Fatal(err)
	}
	if !done.OK || done.File.FileID != wantHash || done.File.Size != int64(size) || !done.File.LocalSaved {
		t.Fatalf("bad complete response: %+v", done)
	}
	if len(svc.ListGroupFiles("g1")) != 1 {
		t.Fatalf("expected one record in g1")
	}

	// Full streaming download.
	dl := func(query string, hdrs map[string]string) *httptest.ResponseRecorder {
		return streamDo(svc, http.MethodGet, "/api/download/stream?"+query, nil, hdrs)
	}
	q := "file_id=" + wantHash + "&group_id=g1"
	w = dl(q, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("download stream: %d %s", w.Code, w.Body.String())
	}
	if w.Header().Get("Accept-Ranges") != "bytes" || w.Header().Get("Content-Length") != fmt.Sprintf("%d", size) {
		t.Fatalf("unexpected headers: %v", w.Header())
	}
	if !bytes.Equal(w.Body.Bytes(), data) {
		t.Fatal("downloaded bytes differ from original")
	}
	// Resume-style open-ended range.
	w = dl(q, map[string]string{"Range": "bytes=1000000-"})
	if w.Code != http.StatusPartialContent {
		t.Fatalf("range download: %d %s", w.Code, w.Body.String())
	}
	if !bytes.Equal(w.Body.Bytes(), data[1000000:]) {
		t.Fatal("range download content mismatch")
	}
	if cr := w.Header().Get("Content-Range"); cr != fmt.Sprintf("bytes 1000000-%d/%d", size-1, size) {
		t.Fatalf("Content-Range = %q", cr)
	}
	// Suffix range and bounded range.
	if w = dl(q, map[string]string{"Range": "bytes=-500"}); w.Code != http.StatusPartialContent || !bytes.Equal(w.Body.Bytes(), data[size-500:]) {
		t.Fatalf("suffix range: %d len=%d", w.Code, w.Body.Len())
	}
	if w = dl(q, map[string]string{"Range": "bytes=0-99"}); w.Code != http.StatusPartialContent || !bytes.Equal(w.Body.Bytes(), data[:100]) {
		t.Fatalf("bounded range: %d len=%d", w.Code, w.Body.Len())
	}
	// Unsatisfiable range.
	if w = dl(q, map[string]string{"Range": "bytes=999999999-"}); w.Code != http.StatusRequestedRangeNotSatisfiable {
		t.Fatalf("unsatisfiable range: %d", w.Code)
	}
	// Group isolation: wrong group or missing group on a private file.
	if w = dl("file_id="+wantHash+"&group_id=g2", nil); w.Code != http.StatusForbidden {
		t.Fatalf("wrong group download: %d", w.Code)
	}
	if w = dl("file_id="+wantHash, nil); w.Code != http.StatusForbidden {
		t.Fatalf("missing group download: %d", w.Code)
	}

	// Restart: a fresh service on the same data dir serves the same bytes.
	restarted := NewService(nil)
	if err := restarted.ConfigureStore(dir); err != nil {
		t.Fatal(err)
	}
	w = streamDo(restarted, http.MethodGet, "/api/download/stream?"+q, nil, nil)
	if w.Code != http.StatusOK || !bytes.Equal(w.Body.Bytes(), data) {
		t.Fatalf("download after restart failed: %d len=%d", w.Code, w.Body.Len())
	}
}

func TestStreamUploadCancelAndMismatchCleanUp(t *testing.T) {
	dir := t.TempDir()
	svc := NewService(nil)
	if err := svc.ConfigureStore(dir); err != nil {
		t.Fatal(err)
	}
	chunkFileCount := func() int {
		entries, err := os.ReadDir(filepath.Join(dir, driveChunksDir))
		if err != nil {
			if os.IsNotExist(err) {
				return 0
			}
			t.Fatal(err)
		}
		return len(entries)
	}
	payload := bytes.Repeat([]byte("cancel-me-"), 250000) // ~2.5 MB, three chunks
	want := sha256.Sum256(payload)
	_ = want

	// 1) Cancel mid-upload: session gone, orphan chunks removed from disk and
	// memory, nothing listed.
	init := mustStreamInit(t, svc, "g1", "cancel.bin", payload, "", 0)
	id := init.UploadID
	if w := streamDo(svc, http.MethodPut, fmt.Sprintf("/api/upload/stream/chunk?upload_id=%s&offset=0", id), payload[:DefaultChunkSize], nil); w.Code != http.StatusOK {
		t.Fatalf("chunk0: %d %s", w.Code, w.Body.String())
	}
	if chunkFileCount() == 0 {
		t.Fatal("expected accepted chunk to be persisted before cancel")
	}
	if w := streamDo(svc, http.MethodDelete, "/api/upload/stream?upload_id="+id, nil, nil); w.Code != http.StatusOK {
		t.Fatalf("abort: %d %s", w.Code, w.Body.String())
	}
	if w := streamDo(svc, http.MethodGet, "/api/upload/stream/status?upload_id="+id, nil, nil); w.Code != http.StatusNotFound {
		t.Fatalf("status after abort: %d", w.Code)
	}
	if n := chunkFileCount(); n != 0 {
		t.Fatalf("abort left %d orphan chunk files", n)
	}
	if len(svc.ListFiles()) != 0 {
		t.Fatalf("aborted upload must not create a file record")
	}

	// 2) Declared whole-file SHA mismatch: complete is rejected, session and
	// chunks are cleaned, no record stored.
	wrong := bytes.Repeat([]byte{0xAB}, len(payload))
	init = mustStreamInit(t, svc, "g1", "wrong.bin", payload, hex.EncodeToString(wrong[:32]), 0)
	mustStreamUploadAll(t, svc, init.UploadID, payload)
	if w := streamDo(svc, http.MethodPost, "/api/upload/stream/complete", []byte(`{"upload_id":"`+init.UploadID+`"}`), nil); w.Code != http.StatusBadRequest {
		t.Fatalf("sha mismatch complete: %d %s", w.Code, w.Body.String())
	}
	if n := chunkFileCount(); n != 0 {
		t.Fatalf("sha mismatch left %d orphan chunk files", n)
	}
	if len(svc.ListFiles()) != 0 {
		t.Fatalf("sha mismatch must not create a file record")
	}

	// 3) Quota exceeded at commit: rejected and cleaned.
	svc.SetStorageQuota(10)
	init = mustStreamInit(t, svc, "g1", "quota.bin", payload, hex.EncodeToString(want[:]), 0)
	mustStreamUploadAll(t, svc, init.UploadID, payload)
	if w := streamDo(svc, http.MethodPost, "/api/upload/stream/complete", []byte(`{"upload_id":"`+init.UploadID+`"}`), nil); w.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("quota complete: %d %s", w.Code, w.Body.String())
	}
	if n := chunkFileCount(); n != 0 {
		t.Fatalf("quota rejection left %d orphan chunk files", n)
	}
	if len(svc.ListFiles()) != 0 {
		t.Fatalf("quota rejection must not create a file record")
	}
}

func TestStreamDownloadPullsMissingChunksFromPeerOnDemand(t *testing.T) {
	svcA := NewService(nil)
	svcB := NewService(nil)
	if err := svcB.ConfigureStore(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	data := make([]byte, 2<<20+777)
	if _, err := rand.Read(data); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	hash := hex.EncodeToString(sum[:])
	recA, err := svcA.StoreGroupFile("g1", "remote.bin", data, 0)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	svcA.SetWireAuthorizer(groupAuthorizer(map[string]map[string]bool{"g1": {"peer-b": true}}))
	svcB.SetPeerStream(func(ctx context.Context, groupID string) ([]net.Conn, func(), error) {
		if groupID != "g1" {
			return nil, nil, fmt.Errorf("unexpected group %q", groupID)
		}
		conn, done := pipeAs(ctx, svcA, "peer-b", "peer-a")
		return []net.Conn{conn}, done, nil
	})

	// B only knows the record through the remote table (catalog only).
	conn, done := pipeAs(ctx, svcA, "peer-b", "peer-a")
	if _, err := svcB.SyncFileTableStats(conn, "g1"); err != nil {
		done()
		t.Fatal(err)
	}
	done()
	if got := svcB.ListGroupFiles("g1"); len(got) != 1 || got[0].LocalSaved {
		t.Fatalf("expected catalog-only remote record, got %+v", got)
	}
	if got := svcB.ListGroupFiles("g1"); len(got) == 1 && got[0].FileID != recA.FileID {
		t.Fatalf("unexpected file id %s", got[0].FileID)
	}
	// Streaming download on B pulls every chunk from A then serves them.
	w := streamDo(svcB, http.MethodGet, "/api/download/stream?file_id="+hash+"&group_id=g1", nil, nil)
	if w.Code != http.StatusOK || !bytes.Equal(w.Body.Bytes(), data) {
		t.Fatalf("on-demand stream download: %d len=%d", w.Code, w.Body.Len())
	}
	got := svcB.ListGroupFiles("g1")
	if len(got) != 1 || !got[0].LocalSaved {
		t.Fatalf("expected LocalSaved after fetch, got %+v", got)
	}
	// Cross-group still rejected on the streaming endpoint.
	if w := streamDo(svcB, http.MethodGet, "/api/download/stream?file_id="+hash+"&group_id=g2", nil, nil); w.Code != http.StatusForbidden {
		t.Fatalf("cross-group stream download: %d", w.Code)
	}
}
