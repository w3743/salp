package drive

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Streaming chunked upload/download API.
//
// Upload flow:
//   POST   /api/upload/stream/init                        -> create an upload session
//   PUT    /api/upload/stream/chunk?upload_id=&offset=N   -> send one raw chunk (retry-safe)
//   GET    /api/upload/stream/status?upload_id=           -> query progress (resume support)
//   POST   /api/upload/stream/complete                    -> verify whole SHA-256 and store
//   DELETE /api/upload/stream?upload_id=                  -> cancel and release chunks
//
// Download flow:
//   GET /api/download/stream?file_id=&group_id=           -> raw bytes, supports single Range
//
// Bodies are raw bytes, never Base64 JSON, so files larger than the legacy
// 8 MiB JSON request limit work and clients can resume with Range.

const (
	uploadSessionTTL = 24 * time.Hour
	maxStreamJSON    = 64 << 10
	maxStreamFileLen = int64(1) << 50
)

type uploadSession struct {
	ID          string
	GroupID     string
	Name        string
	Size        int64
	SHA256      string // optional expected whole-file hash (lowercase hex)
	Replicas    int
	ChunkSize   int
	ChunkHashes []string
	ChunkSizes  []int64
	Received    int64
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

func (u *uploadSession) totalChunks() int {
	return int((u.Size-1)/int64(DefaultChunkSize)) + 1
}

func writeStreamJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// abortUploadLocked removes an upload session and releases any chunk that is
// no longer referenced by a live file record, a chunk-group grant or another
// in-flight upload. Callers must hold s.uploadMu.
func (s *Service) abortUploadLocked(id string) bool {
	sess, ok := s.uploads[id]
	if !ok {
		return false
	}
	delete(s.uploads, id)
	hashes := append([]string(nil), sess.ChunkHashes...)
	s.mu.Lock()
	s.releaseUploadChunksLocked(hashes)
	s.mu.Unlock()
	return true
}

// releaseUploadChunksLocked drops chunk data that nothing references anymore.
// Callers must hold s.uploadMu AND s.mu (write). s.uploads is read here so the
// uploadMu requirement matters.
func (s *Service) releaseUploadChunksLocked(hashes []string) {
	seen := make(map[string]bool, len(hashes))
	for _, h := range hashes {
		if seen[h] {
			continue
		}
		seen[h] = true
		if s.chunkStillReferencedLocked(h) {
			continue
		}
		delete(s.chunks, h)
		kept := s.chunkOrder[:0]
		for _, oh := range s.chunkOrder {
			if oh != h {
				kept = append(kept, oh)
			}
		}
		s.chunkOrder = kept
		if s.storeDir != "" {
			_ = os.Remove(filepath.Join(s.storeDir, driveChunksDir, h))
		}
	}
}

func (s *Service) chunkStillReferencedLocked(h string) bool {
	if len(s.chunkGroups[h]) > 0 {
		return true
	}
	for _, rec := range s.files {
		if rec.Deleted {
			continue
		}
		for _, ch := range rec.ChunkHashes {
			if strings.EqualFold(ch, h) {
				return true
			}
		}
	}
	for _, sess := range s.uploads {
		for _, ch := range sess.ChunkHashes {
			if strings.EqualFold(ch, h) {
				return true
			}
		}
	}
	return false
}

func (s *Service) handleStreamInit(w http.ResponseWriter, r *http.Request) {
	var req struct {
		GroupID  string `json:"group_id"`
		Name     string `json:"name"`
		Size     int64  `json:"size"`
		SHA256   string `json:"sha256"`
		Replicas int    `json:"replicas"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxStreamJSON)).Decode(&req); err != nil {
		writeStreamJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid init json"})
		return
	}
	if req.Size <= 0 {
		writeStreamJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "size must be positive"})
		return
	}
	if req.Size > maxStreamFileLen {
		writeStreamJSON(w, http.StatusRequestEntityTooLarge, map[string]any{"ok": false, "error": "file too large"})
		return
	}
	name := SanitizeFilename(req.Name)
	if strings.TrimSpace(req.Name) == "" {
		writeStreamJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "name required"})
		return
	}
	wantSHA := strings.ToLower(strings.TrimSpace(req.SHA256))
	if wantSHA != "" && !isHexSHA256(wantSHA) {
		writeStreamJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "sha256 must be 64 hex chars"})
		return
	}
	if req.Replicas <= 0 {
		req.Replicas = 2
	}
	var idBytes [16]byte
	if _, err := rand.Read(idBytes[:]); err != nil {
		writeStreamJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "cannot allocate upload id"})
		return
	}
	id := hex.EncodeToString(idBytes[:])
	now := time.Now()
	sess := &uploadSession{
		ID:        id,
		GroupID:   normalizeGroupID(req.GroupID),
		Name:      name,
		Size:      req.Size,
		SHA256:    wantSHA,
		Replicas:  req.Replicas,
		ChunkSize: DefaultChunkSize,
		CreatedAt: now,
		UpdatedAt: now,
	}
	s.uploadMu.Lock()
	if s.uploads == nil {
		s.uploads = make(map[string]*uploadSession)
	}
	// Drop stale abandoned sessions so their chunks do not linger forever.
	for oldID, old := range s.uploads {
		if now.Sub(old.UpdatedAt) > uploadSessionTTL {
			s.abortUploadLocked(oldID)
		}
	}
	for s.uploads[id] != nil {
		_, _ = rand.Read(idBytes[:])
		id = hex.EncodeToString(idBytes[:])
		sess.ID = id
	}
	s.uploads[id] = sess
	total := sess.totalChunks()
	s.uploadMu.Unlock()
	writeStreamJSON(w, http.StatusOK, map[string]any{
		"ok":           true,
		"upload_id":    id,
		"chunk_size":   DefaultChunkSize,
		"total_chunks": total,
		"size":         req.Size,
		"received":     0,
		"next_offset":  0,
	})
}

func (s *Service) handleStreamChunk(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	id := strings.TrimSpace(q.Get("upload_id"))
	if id == "" {
		writeStreamJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "upload_id required"})
		return
	}
	offset, err := strconv.ParseInt(strings.TrimSpace(q.Get("offset")), 10, 64)
	if err != nil || offset < 0 {
		writeStreamJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid offset"})
		return
	}
	// Read at most one chunk (+1 byte to detect oversize).
	body := http.MaxBytesReader(w, r.Body, int64(DefaultChunkSize)+1)
	data, err := io.ReadAll(body)
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			writeStreamJSON(w, http.StatusRequestEntityTooLarge, map[string]any{"ok": false, "error": "chunk exceeds chunk_size"})
			return
		}
		writeStreamJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "cannot read chunk body"})
		return
	}
	if len(data) == 0 {
		writeStreamJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "empty chunk"})
		return
	}
	chunkSize := int64(DefaultChunkSize)
	if offset%chunkSize != 0 {
		writeStreamJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "offset must align to chunk_size"})
		return
	}
	sum := sha256.Sum256(data)
	hash := hex.EncodeToString(sum[:])
	if hdr := strings.ToLower(strings.TrimSpace(r.Header.Get("X-Chunk-Sha256"))); hdr != "" && hdr != hash {
		writeStreamJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "chunk sha256 mismatch"})
		return
	}

	s.uploadMu.Lock()
	sess := s.uploads[id]
	if sess == nil {
		s.uploadMu.Unlock()
		writeStreamJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "unknown upload_id"})
		return
	}
	index := int(offset / chunkSize)
	if index >= sess.totalChunks() {
		s.uploadMu.Unlock()
		writeStreamJSON(w, http.StatusConflict, map[string]any{"ok": false, "error": "offset beyond file size"})
		return
	}
	remaining := sess.Size - offset
	expectedLen := chunkSize
	if remaining < expectedLen {
		expectedLen = remaining
	}
	if int64(len(data)) != expectedLen {
		s.uploadMu.Unlock()
		writeStreamJSON(w, http.StatusBadRequest, map[string]any{
			"ok": false, "error": fmt.Sprintf("chunk length %d, expected %d", len(data), expectedLen),
		})
		return
	}

	if index < len(sess.ChunkHashes) {
		// Idempotent retry of an already accepted chunk.
		if sess.ChunkHashes[index] == hash && sess.ChunkSizes[index] == int64(len(data)) {
			recv := sess.Received
			s.uploadMu.Unlock()
			writeStreamJSON(w, http.StatusOK, map[string]any{"ok": true, "duplicate": true, "received": recv, "next_offset": recv})
			return
		}
		expectedOff := sess.Received
		s.uploadMu.Unlock()
		writeStreamJSON(w, http.StatusConflict, map[string]any{
			"ok": false, "error": "chunk differs from already accepted chunk", "expected_offset": expectedOff,
		})
		return
	}
	if index > len(sess.ChunkHashes) {
		expectedOff := sess.Received
		s.uploadMu.Unlock()
		writeStreamJSON(w, http.StatusConflict, map[string]any{
			"ok": false, "error": "out of order chunk", "expected_offset": expectedOff,
		})
		return
	}

	// Persist the chunk under s.mu, but do not grant it to any group yet: an
	// unfinished upload is not a file and must not become wire-readable.
	s.mu.Lock()
	if err := s.persistChunkLocked(hash, data); err != nil {
		s.mu.Unlock()
		s.uploadMu.Unlock()
		writeStreamJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "cannot persist chunk"})
		return
	}
	if s.chunks == nil {
		s.chunks = make(map[string][]byte)
	}
	if _, existed := s.chunks[hash]; !existed {
		s.chunkOrder = append(s.chunkOrder, hash)
	}
	s.chunks[hash] = data
	s.mu.Unlock()

	sess.ChunkHashes = append(sess.ChunkHashes, hash)
	sess.ChunkSizes = append(sess.ChunkSizes, int64(len(data)))
	sess.Received += int64(len(data))
	sess.UpdatedAt = time.Now()
	recv := sess.Received
	s.uploadMu.Unlock()
	writeStreamJSON(w, http.StatusOK, map[string]any{"ok": true, "duplicate": false, "received": recv, "next_offset": recv})
}

func (s *Service) handleStreamStatus(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.URL.Query().Get("upload_id"))
	if id == "" {
		writeStreamJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "upload_id required"})
		return
	}
	s.uploadMu.Lock()
	sess := s.uploads[id]
	if sess == nil {
		s.uploadMu.Unlock()
		writeStreamJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "unknown upload_id"})
		return
	}
	resp := map[string]any{
		"ok":           true,
		"upload_id":    sess.ID,
		"group_id":     sess.GroupID,
		"name":         sess.Name,
		"size":         sess.Size,
		"sha256":       sess.SHA256,
		"chunk_size":   sess.ChunkSize,
		"total_chunks": sess.totalChunks(),
		"received":     sess.Received,
		"next_offset":  sess.Received,
		"complete":     sess.Received == sess.Size && len(sess.ChunkHashes) == sess.totalChunks(),
		"chunk_hashes": append([]string(nil), sess.ChunkHashes...),
	}
	s.uploadMu.Unlock()
	writeStreamJSON(w, http.StatusOK, resp)
}

func (s *Service) handleStreamAbort(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.URL.Query().Get("upload_id"))
	if id == "" && r.Body != nil {
		var req struct {
			UploadID string `json:"upload_id"`
		}
		_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, maxStreamJSON)).Decode(&req)
		id = strings.TrimSpace(req.UploadID)
	}
	if id == "" {
		writeStreamJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "upload_id required"})
		return
	}
	s.uploadMu.Lock()
	aborted := s.abortUploadLocked(id)
	s.uploadMu.Unlock()
	if !aborted {
		writeStreamJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "unknown upload_id"})
		return
	}
	writeStreamJSON(w, http.StatusOK, map[string]any{"ok": true, "aborted": true})
}

func (s *Service) handleStreamComplete(w http.ResponseWriter, r *http.Request) {
	var req struct {
		UploadID string `json:"upload_id"`
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, maxStreamJSON)).Decode(&req)
	id := strings.TrimSpace(req.UploadID)
	if id == "" {
		id = strings.TrimSpace(r.URL.Query().Get("upload_id"))
	}
	if id == "" {
		writeStreamJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "upload_id required"})
		return
	}
	rec, replicas, status, msg := s.completeStreamUpload(id)
	if status != 0 {
		writeStreamJSON(w, status, map[string]any{"ok": false, "error": msg})
		return
	}
	// uploadResponse may dial peers; it runs after uploadMu was released.
	writeStreamJSON(w, http.StatusOK, s.uploadResponse(r.Context(), rec, replicas))
}

// completeStreamUpload verifies and commits one upload session. It returns a
// zero HTTP status on success, otherwise an HTTP status + message.
func (s *Service) completeStreamUpload(id string) (FileRecord, int, int, string) {
	s.uploadMu.Lock()
	defer s.uploadMu.Unlock()
	sess := s.uploads[id]
	if sess == nil {
		return FileRecord{}, 0, http.StatusNotFound, "unknown upload_id"
	}
	total := sess.totalChunks()
	if sess.Received != sess.Size || len(sess.ChunkHashes) != total {
		return FileRecord{}, 0, http.StatusConflict, "upload incomplete"
	}
	hashes := append([]string(nil), sess.ChunkHashes...)
	sizes := append([]int64(nil), sess.ChunkSizes...)

	// Stream every chunk through one hasher; the whole file never sits in
	// memory at once.
	hasher := sha256.New()
	var offset int64
	for i, h := range hashes {
		s.mu.RLock()
		data, exists, err := s.loadChunkLocked(h)
		if err == nil && exists {
			hasher.Write(data)
		}
		s.mu.RUnlock()
		if err != nil || !exists {
			s.abortUploadLocked(id)
			return FileRecord{}, 0, http.StatusConflict, "upload chunk missing; re-send the upload"
		}
		if int64(len(data)) != sizes[i] {
			s.abortUploadLocked(id)
			return FileRecord{}, 0, http.StatusConflict, "upload chunk size mismatch"
		}
		offset += int64(len(data))
	}
	fileHash := hex.EncodeToString(hasher.Sum(nil))
	if sess.SHA256 != "" && fileHash != sess.SHA256 {
		s.abortUploadLocked(id)
		return FileRecord{}, 0, http.StatusBadRequest, "sha256 mismatch"
	}
	if offset != sess.Size {
		s.abortUploadLocked(id)
		return FileRecord{}, 0, http.StatusConflict, "upload length mismatch"
	}

	groupID := normalizeGroupID(sess.GroupID)
	now := time.Now()
	s.mu.Lock()
	key := recordKey(groupID, fileHash)
	if err := s.checkQuotaLocked(groupID, fileHash, sess.Size); err != nil {
		s.mu.Unlock()
		s.abortUploadLocked(id)
		return FileRecord{}, 0, http.StatusRequestEntityTooLarge, err.Error()
	}
	var chunksMeta []Chunk
	var off int64
	for i, h := range hashes {
		chunksMeta = append(chunksMeta, Chunk{Index: i, Offset: off, Size: int(sizes[i]), SHA256: h})
		off += sizes[i]
	}
	var plan map[string][]string
	if len(s.relays) > 0 && sess.Replicas > 0 {
		plan = ReplicaPlan(chunksMeta, s.relays, sess.Replicas)
	}
	rec := FileRecord{
		FileID:      fileHash,
		GroupID:     groupID,
		Name:        sess.Name,
		Size:        sess.Size,
		SHA256:      fileHash,
		ChunkHashes: hashes,
		Replicas:    plan,
		LocalSaved:  true,
		CreatedAt:   now.Unix(),
		UpdatedAt:   now.UnixMilli(),
	}
	prev, hadPrev := s.files[key]
	if hadPrev && !prev.Deleted {
		rec.CreatedAt = prev.CreatedAt
		rec.ConfirmedPeers = append([]string(nil), prev.ConfirmedPeers...)
	}
	for _, h := range hashes {
		s.grantChunkGroupLocked(groupID, h)
	}
	s.files[key] = rec
	s.enforceChunkCapLocked()
	if err := s.persistManifestLocked(); err != nil {
		if hadPrev {
			s.files[key] = prev
		} else {
			delete(s.files, key)
		}
		s.mu.Unlock()
		// Release chunks that the failed commit did not keep referenced.
		delete(s.uploads, id)
		s.mu.Lock()
		s.releaseUploadChunksLocked(hashes)
		s.mu.Unlock()
		return FileRecord{}, 0, http.StatusInternalServerError, "cannot persist file table"
	}
	s.mu.Unlock()
	delete(s.uploads, id)
	return cloneRecord(rec), sess.Replicas, 0, ""
}

// localChunkLayout reports the total size of the locally loadable chunks of
// rec and whether every chunk was present and hash-valid.
func (s *Service) localChunkLayout(rec FileRecord) (int64, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var total int64
	for _, h := range rec.ChunkHashes {
		data, ok, err := s.loadChunkLocked(h)
		if err != nil || !ok {
			return 0, false
		}
		total += int64(len(data))
	}
	return total, true
}

// parseStreamRange parses a single HTTP byte range. ok=false means the range
// is unsatisfiable or malformed and the caller should answer 416.
func parseStreamRange(header string, size int64) (start, end int64, partial, ok bool) {
	header = strings.TrimSpace(header)
	if header == "" {
		return 0, size - 1, false, true
	}
	if size <= 0 || !strings.HasPrefix(header, "bytes=") {
		return 0, 0, false, false
	}
	spec := strings.TrimSpace(strings.TrimPrefix(header, "bytes="))
	if spec == "" || strings.Contains(spec, ",") {
		return 0, 0, false, false
	}
	a, b, found := strings.Cut(spec, "-")
	if !found {
		return 0, 0, false, false
	}
	a = strings.TrimSpace(a)
	b = strings.TrimSpace(b)
	if a == "" {
		n, err := strconv.ParseInt(b, 10, 64)
		if err != nil || n <= 0 {
			return 0, 0, false, false
		}
		if n > size {
			n = size
		}
		return size - n, size - 1, true, true
	}
	start, err := strconv.ParseInt(a, 10, 64)
	if err != nil || start < 0 || start >= size {
		return 0, 0, false, false
	}
	if b == "" {
		return start, size - 1, true, true
	}
	end, err = strconv.ParseInt(b, 10, 64)
	if err != nil || end < start {
		return 0, 0, false, false
	}
	if end >= size {
		end = size - 1
	}
	return start, end, true, true
}

func (s *Service) handleDownloadStream(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	fileID := strings.ToLower(strings.TrimSpace(q.Get("file_id")))
	if fileID == "" {
		http.Error(w, "missing file_id", http.StatusBadRequest)
		return
	}
	reqGroup := strings.TrimSpace(q.Get("group_id"))
	s.mu.RLock()
	rec, ok, ambiguous := s.resolveDownloadRecordLocked(fileID, reqGroup)
	s.mu.RUnlock()
	if !ok {
		if ambiguous {
			http.Error(w, "forbidden: group_id required", http.StatusForbidden)
			return
		}
		http.Error(w, "drive: unknown file "+fileID, http.StatusNotFound)
		return
	}
	if rec.Deleted {
		http.Error(w, "drive: unknown file "+fileID, http.StatusNotFound)
		return
	}
	if !downloadGroupAllowed(rec, reqGroup) {
		http.Error(w, "forbidden: group mismatch", http.StatusForbidden)
		return
	}
	if _, ready := s.localChunkLayout(rec); !ready {
		// Pull every missing chunk on demand from same-group peers, then serve
		// the bytes from local storage. FetchFile verifies the whole SHA-256.
		fctx, cancel := context.WithTimeout(r.Context(), 120*time.Second)
		_, _, err := s.FetchFileInGroup(fctx, rec.EffectiveGroup(), fileID)
		cancel()
		if err != nil {
			http.Error(w, "drive: fetch failed: "+err.Error(), http.StatusBadGateway)
			return
		}
		rec, ok = s.getRecordInGroup(rec.EffectiveGroup(), fileID)
		if !ok || rec.Deleted {
			http.Error(w, "drive: file was removed", http.StatusNotFound)
			return
		}
		if !downloadGroupAllowed(rec, reqGroup) {
			http.Error(w, "forbidden: group mismatch", http.StatusForbidden)
			return
		}
	}
	total, ready := s.localChunkLayout(rec)
	if !ready || total != rec.Size || rec.Size <= 0 {
		http.Error(w, "drive: local file is incomplete or corrupt", http.StatusInternalServerError)
		return
	}

	start, end, partial, ok := parseStreamRange(r.Header.Get("Range"), rec.Size)
	if !ok {
		w.Header().Set("Content-Range", fmt.Sprintf("bytes */%d", rec.Size))
		http.Error(w, "range not satisfiable", http.StatusRequestedRangeNotSatisfiable)
		return
	}
	length := end - start + 1
	disp := mime.FormatMediaType("attachment", map[string]string{"filename": rec.Name})
	if disp == "" {
		disp = fmt.Sprintf("attachment; filename=%q", rec.Name)
	}
	hdr := w.Header()
	hdr.Set("Content-Type", "application/octet-stream")
	hdr.Set("Content-Disposition", disp)
	hdr.Set("Accept-Ranges", "bytes")
	hdr.Set("Cache-Control", "no-store")
	hdr.Set("Content-Length", strconv.FormatInt(length, 10))
	status := http.StatusOK
	if partial {
		status = http.StatusPartialContent
		hdr.Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, rec.Size))
	}
	w.WriteHeader(status)
	flusher := http.NewResponseController(w)

	var written int64
	var off int64
	for _, h := range rec.ChunkHashes {
		if written >= length {
			break
		}
		if r.Context().Err() != nil {
			return
		}
		s.mu.RLock()
		data, exists, err := s.loadChunkLocked(h)
		s.mu.RUnlock()
		if err != nil || !exists {
			// Headers are already sent; aborting the body makes the client see
			// a truncated response and resume via Range.
			return
		}
		cstart := off
		cend := off + int64(len(data)) - 1
		off += int64(len(data))
		if cend < start {
			continue
		}
		lo := int64(0)
		if start > cstart {
			lo = start - cstart
		}
		hi := int64(len(data)) - 1
		if end < cend {
			hi = end - cstart
		}
		if hi < lo {
			continue
		}
		n, werr := w.Write(data[lo : hi+1])
		written += int64(n)
		if werr != nil {
			return
		}
		_ = flusher.Flush()
	}
}
