package drive

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/w3743/salp/pkg/pluginhost/pb"
)

// FileRecord describes a stored content-addressed file and its multi-relay
// replica placement plan.
type FileRecord struct {
	FileID         string              `json:"file_id"`
	GroupID        string              `json:"group_id,omitempty"`
	Name           string              `json:"name"`
	Size           int64               `json:"size"`
	SHA256         string              `json:"sha256"`
	ChunkHashes    []string            `json:"chunk_hashes"`
	Replicas       map[string][]string `json:"replicas,omitempty"`
	LocalSaved     bool                `json:"local_saved"`
	ConfirmedPeers []string            `json:"confirmed_peers,omitempty"`
	CreatedAt      int64               `json:"created_at"`
}

type driveWireRequest struct {
	Op      string `json:"op"` // "put_chunk" | "get_chunk" | "list"
	GroupID string `json:"group_id,omitempty"`
	PeerID  string `json:"peer_id,omitempty"`
	Hash    string `json:"hash,omitempty"`
	Data64  string `json:"data_b64,omitempty"`
}

// ErrQuotaExceeded is returned when storing a file would exceed the configured
// local storage limit.
var ErrQuotaExceeded = errors.New("drive: storage quota exceeded")

// Service implements the official Salp encrypted drive and multi-relay chunk
// distribution plugin (BuiltinPlugin + HTTP UI/API).
type Service struct {
	mu            sync.RWMutex
	storeDir      string
	maxBytes      int64
	maxChunkBytes int64
	wireAuth      func(groupID, peerID string) bool
	chunks        map[string][]byte
	chunkOrder    []string
	files         map[string]FileRecord
	relays        []string
	// peerStream opens group-stream connections to the online peers; nil
	// until the node wires it (SALP #107 follow-up).
	peerStream func(ctx context.Context, groupID string) ([]net.Conn, func(), error)
}

// SetPeerStream installs the group-stream dialer used by the refresh entry
// and by on-demand content pulls. Passing nil disables both.
func (s *Service) SetPeerStream(fn func(ctx context.Context, groupID string) ([]net.Conn, func(), error)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.peerStream = fn
}

// NewService creates a drive plugin service.
func NewService(relays []string) *Service {
	return &Service{
		chunks:        make(map[string][]byte),
		files:         make(map[string]FileRecord),
		relays:        append([]string(nil), relays...),
		maxChunkBytes: 64 << 20,
	}
}

func (s *Service) Manifest() *pb.PluginManifest { return Manifest() }

// SetWireAuthorizer installs an optional authorization predicate checked for
// every inbound wire "list", "get_chunk", and "put_chunk" request.
func (s *Service) SetWireAuthorizer(fn func(groupID, peerID string) bool) {
	s.mu.Lock()
	s.wireAuth = fn
	s.mu.Unlock()
}

// SetStorageQuota sets the maximum cumulative file bytes allowed on this node.
// A non-positive value disables the limit.
// SetChunkQuota caps the in-memory+on-disk chunk cache bytes (SALP-M14 item
// 2); zero disables the cap. Eviction is oldest-first.
func (s *Service) SetChunkQuota(maxChunkBytes int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if maxChunkBytes <= 0 {
		s.maxChunkBytes = 0
	} else {
		s.maxChunkBytes = maxChunkBytes
	}
	s.enforceChunkCapLocked()
}

// enforceChunkCapLocked evicts oldest chunks (insertion order) until the
// cache fits maxChunkBytes; stale order entries are skipped.
func (s *Service) enforceChunkCapLocked() {
	if s.maxChunkBytes <= 0 {
		return
	}
	total := int64(0)
	for _, d := range s.chunks {
		total += int64(len(d))
	}
	for total > s.maxChunkBytes && len(s.chunkOrder) > 0 {
		h := s.chunkOrder[0]
		s.chunkOrder = s.chunkOrder[1:]
		d, ok := s.chunks[h]
		if !ok {
			continue
		}
		delete(s.chunks, h)
		total -= int64(len(d))
		if s.storeDir != "" {
			_ = os.Remove(filepath.Join(s.storeDir, driveChunksDir, h))
		}
	}
}

func (s *Service) SetStorageQuota(maxBytes int64) {
	s.mu.Lock()
	if maxBytes <= 0 {
		s.maxBytes = 0
	} else {
		s.maxBytes = maxBytes
	}
	s.mu.Unlock()
}

// StorageUsage returns the current total size of stored files and the configured quota (0 = unlimited).
func (s *Service) StorageUsage() (usedBytes, maxBytes int64) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.usedBytesLocked(), s.maxBytes
}

func (s *Service) usedBytesLocked() int64 {
	var total int64
	for _, f := range s.files {
		total += f.Size
	}
	return total
}

func (s *Service) checkQuotaLocked(fileID string, incoming int64) error {
	if s.maxBytes <= 0 {
		return nil
	}
	if _, exists := s.files[fileID]; exists {
		return nil // idempotent overwrite of same content-addressed file
	}
	if s.usedBytesLocked()+incoming > s.maxBytes {
		return ErrQuotaExceeded
	}
	return nil
}

// SetRelays updates the candidate relay peer list used for ReplicaPlan.
func (s *Service) SetRelays(relays []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.relays = append([]string(nil), relays...)
}

// StoreFile splits data into content-addressed chunks, verifies hashes, builds
// a deterministic multi-relay replica plan, and stores the file record.
func (s *Service) StoreFile(rawName string, data []byte, replicasPerChunk int) (FileRecord, error) {
	return s.StoreGroupFile("", rawName, data, replicasPerChunk)
}

// StoreGroupFile stores a file scoped to a specific group/network ID.
func (s *Service) StoreGroupFile(groupID, rawName string, data []byte, replicasPerChunk int) (FileRecord, error) {
	if len(data) == 0 {
		return FileRecord{}, errors.New("drive: empty file")
	}
	name := SanitizeFilename(rawName)
	chunks := Split(data, DefaultChunkSize)
	totalSum := sha256.Sum256(data)
	fileID := hex.EncodeToString(totalSum[:])
	hashes := make([]string, 0, len(chunks))

	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkQuotaLocked(fileID, int64(len(data))); err != nil {
		return FileRecord{}, err
	}
	for _, c := range chunks {
		cp := make([]byte, len(c.Data))
		copy(cp, c.Data)
		if err := s.persistChunkLocked(c.SHA256, cp); err != nil {
			return FileRecord{}, err
		}
		if _, existed := s.chunks[c.SHA256]; !existed {
			s.chunkOrder = append(s.chunkOrder, c.SHA256)
		}
		s.chunks[c.SHA256] = cp
		hashes = append(hashes, c.SHA256)
	}
	s.enforceChunkCapLocked()
	var plan map[string][]string
	if len(s.relays) > 0 && replicasPerChunk > 0 {
		plan = ReplicaPlan(chunks, s.relays, replicasPerChunk)
	}
	rec := FileRecord{
		FileID:      fileID,
		GroupID:     strings.TrimSpace(groupID),
		Name:        name,
		Size:        int64(len(data)),
		SHA256:      fileID,
		ChunkHashes: hashes,
		Replicas:    plan,
		LocalSaved:  true,
		CreatedAt:   time.Now().Unix(),
	}
	s.files[fileID] = rec
	if err := s.persistManifestLocked(); err != nil {
		delete(s.files, fileID)
		return FileRecord{}, err
	}
	return rec, nil
}

// ReadFile reassembles and hash-verifies a stored file.
func (s *Service) ReadFile(fileID string) (FileRecord, []byte, error) {
	s.mu.RLock()
	rec, ok := s.files[fileID]
	if !ok {
		s.mu.RUnlock()
		return FileRecord{}, nil, fmt.Errorf("drive: unknown file %q", fileID)
	}
	chunks := make([]Chunk, 0, len(rec.ChunkHashes))
	var off int64
	for i, h := range rec.ChunkHashes {
		data, exists, err := s.loadChunkLocked(h)
		if err != nil {
			s.mu.RUnlock()
			return FileRecord{}, nil, err
		}
		if !exists {
			s.mu.RUnlock()
			return FileRecord{}, nil, fmt.Errorf("drive: missing chunk %s", h)
		}
		chunks = append(chunks, Chunk{
			Index: i, Offset: off, Size: len(data), SHA256: h, Data: data,
		})
		off += int64(len(data))
	}
	s.mu.RUnlock()
	out, err := Reassemble(chunks)
	return rec, out, err
}

// ListFiles returns all stored file records.
func (s *Service) ListFiles() []FileRecord {
	return s.ListGroupFiles("")
}

// ListGroupFiles returns stored file records scoped to groupID (empty returns all).
func (s *Service) ListGroupFiles(groupID string) []FileRecord {
	groupID = strings.TrimSpace(groupID)
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]FileRecord, 0, len(s.files))
	for _, f := range s.files {
		if groupID == "" || f.GroupID == groupID || (groupID == "public" && f.GroupID == "") {
			out = append(out, f)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].FileID < out[j].FileID })
	return out
}

// DeleteFile removes a file record from the drive index.
func (s *Service) DeleteFile(fileID string) bool {
	fileID = strings.TrimSpace(fileID)
	if fileID == "" {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.files[fileID]; !ok {
		return false
	}
	prev := s.files[fileID]
	delete(s.files, fileID)
	// SALP-M14 item 2: chunks are content-addressed and shared; sweep the
	// ones no remaining file references so deletes actually free bytes.
	used := make(map[string]struct{})
	for _, rec := range s.files {
		for _, h := range rec.ChunkHashes {
			used[strings.ToLower(strings.TrimSpace(h))] = struct{}{}
		}
	}
	for h := range s.chunks {
		if _, keep := used[h]; keep {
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
	if err := s.persistManifestLocked(); err != nil {
		s.files[fileID] = prev
		return false
	}
	return true
}

// Serve handles /salp/official/drive/1.0 chunk/list requests over net.Conn.
func (s *Service) Serve(ctx context.Context, conn net.Conn) error {
	defer conn.Close()
	r := bufio.NewReader(io.LimitReader(conn, 4<<20))
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		var lenBuf [4]byte
		if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		n := binary.BigEndian.Uint32(lenBuf[:])
		if n == 0 || n > 4<<20 {
			return errors.New("drive: invalid frame size")
		}
		raw := make([]byte, n)
		if _, err := io.ReadFull(r, raw); err != nil {
			return err
		}
		var req driveWireRequest
		var resp map[string]any
		if err := json.Unmarshal(raw, &req); err != nil {
			resp = map[string]any{"ok": false, "error": err.Error()}
		} else {
			resp = s.handleWire(req)
		}
		out, _ := json.Marshal(resp)
		var outLen [4]byte
		binary.BigEndian.PutUint32(outLen[:], uint32(len(out)))
		if _, err := conn.Write(outLen[:]); err != nil {
			return err
		}
		if _, err := conn.Write(out); err != nil {
			return err
		}
	}
}

func (s *Service) handleWire(req driveWireRequest) map[string]any {
	s.mu.RLock()
	auth := s.wireAuth
	s.mu.RUnlock()
	if auth != nil && (req.Op == "list" || req.Op == "get_chunk" || req.Op == "put_chunk") {
		if !auth(strings.TrimSpace(req.GroupID), strings.TrimSpace(req.PeerID)) {
			return map[string]any{"ok": false, "error": "unauthorized"}
		}
	}
	switch req.Op {
	case "put_chunk":
		data, err := base64.StdEncoding.DecodeString(req.Data64)
		if err != nil {
			return map[string]any{"ok": false, "error": "invalid base64"}
		}
		sum := sha256.Sum256(data)
		got := hex.EncodeToString(sum[:])
		if req.Hash != "" && !strings.EqualFold(req.Hash, got) {
			return map[string]any{"ok": false, "error": "chunk hash mismatch"}
		}
		s.mu.Lock()
		_, existed := s.chunks[got]
		// SALP-M14 item 3: inbound wire chunks charge the storage quota too,
		// so a remote peer cannot fill a node past its byte budget.
		if !existed && s.maxBytes > 0 && s.usedBytesLocked()+int64(len(data)) > s.maxBytes {
			s.mu.Unlock()
			return map[string]any{"ok": false, "error": ErrQuotaExceeded.Error()}
		}
		if err := s.persistChunkLocked(got, data); err != nil {
			s.mu.Unlock()
			return map[string]any{"ok": false, "error": err.Error()}
		}
		if !existed {
			s.chunkOrder = append(s.chunkOrder, got)
		}
		s.chunks[got] = data
		s.enforceChunkCapLocked()
		s.mu.Unlock()
		return map[string]any{"ok": true, "hash": got}
	case "get_chunk":
		s.mu.RLock()
		data, ok, err := s.loadChunkLocked(req.Hash)
		s.mu.RUnlock()
		if err != nil {
			return map[string]any{"ok": false, "error": err.Error()}
		}
		if !ok {
			return map[string]any{"ok": false, "error": "chunk not found"}
		}
		return map[string]any{"ok": true, "hash": strings.ToLower(req.Hash), "data_b64": base64.StdEncoding.EncodeToString(data)}
	case "list":
		resp := map[string]any{"ok": true, "files": s.ListGroupFiles(req.GroupID)}
		// SALP-M14 item 1: an unscoped list spans groups; label the response
		// so consumers know the metadata is cross-group.
		if strings.TrimSpace(req.GroupID) == "" {
			resp["cross_group"] = true
		}
		return resp
	default:
		return map[string]any{"ok": false, "error": "unknown op"}
	}
}

// CallStream sends one drive request over conn and decodes the response.
func CallStream(conn net.Conn, op, hash string, data []byte) (map[string]any, error) {
	return CallStreamGroup(conn, op, "", hash, data)
}

// CallStreamGroup sends one drive request scoped to groupID over conn.
func CallStreamGroup(conn net.Conn, op, groupID, hash string, data []byte) (map[string]any, error) {
	req := driveWireRequest{Op: op, GroupID: groupID, Hash: hash}
	if len(data) > 0 {
		req.Data64 = base64.StdEncoding.EncodeToString(data)
	}
	raw, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(raw)))
	if _, err := conn.Write(lenBuf[:]); err != nil {
		return nil, err
	}
	if _, err := conn.Write(raw); err != nil {
		return nil, err
	}
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(lenBuf[:])
	if n > 4<<20 {
		return nil, errors.New("drive: oversized response")
	}
	respRaw := make([]byte, n)
	if _, err := io.ReadFull(conn, respRaw); err != nil {
		return nil, err
	}
	var out map[string]any
	return out, json.Unmarshal(respRaw, &out)
}

// getRecord returns the manifest record for fileID without loading chunks;
// peer records (LocalSaved=false) are included.
func (s *Service) getRecord(fileID string) (FileRecord, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	rec, ok := s.files[fileID]
	return rec, ok
}

// ServeHTTP serves the official Drive plugin workspace mounted at /p/drive/.
func (s *Service) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimPrefix(r.URL.Path, "/p/drive")
	if path == "" {
		path = "/"
	}
	switch {
	case path == "/api/files" && r.Method == http.MethodGet:
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"files": s.ListGroupFiles(r.URL.Query().Get("group_id"))})
	case path == "/api/upload" && r.Method == http.MethodPost:
		var req struct {
			GroupID    string `json:"group_id"`
			Name       string `json:"name"`
			DataBase64 string `json:"data_base64"`
			Replicas   int    `json:"replicas"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 8<<20)).Decode(&req); err != nil {
			http.Error(w, "invalid upload json", http.StatusBadRequest)
			return
		}
		data, err := base64.StdEncoding.DecodeString(req.DataBase64)
		if err != nil {
			http.Error(w, "invalid base64", http.StatusBadRequest)
			return
		}
		if req.Replicas <= 0 {
			req.Replicas = 2
		}
		rec, err := s.StoreGroupFile(req.GroupID, req.Name, data, req.Replicas)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "file": rec})
	case path == "/api/download" && r.Method == http.MethodGet:
		fileID := strings.TrimSpace(r.URL.Query().Get("file_id"))
		if fileID == "" {
			http.Error(w, "missing file_id", http.StatusBadRequest)
			return
		}
		rec, data, err := s.ReadFile(fileID)
		if err != nil {
			// List-first design (SALP #107 follow-up): content is pulled from
			// a peer only when clicked and the local store lacks it.
			rec0, ok0 := s.getRecord(fileID)
			s.mu.RLock()
			peerStream := s.peerStream
			s.mu.RUnlock()
			if !ok0 || peerStream == nil {
				http.Error(w, err.Error(), http.StatusNotFound)
				return
			}
			ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
			conns, done, derr := peerStream(ctx, rec0.GroupID)
			if derr != nil {
				cancel()
				http.Error(w, "drive: no online peer for "+fileID+": "+derr.Error(), http.StatusBadGateway)
				return
			}
			var ferr error
			for _, conn := range conns {
				if _, _, _, ferr = s.FetchFileFromPeer(conn, rec0); ferr == nil {
					break
				}
			}
			done()
			cancel()
			if ferr != nil {
				http.Error(w, ferr.Error(), http.StatusBadGateway)
				return
			}
			if rec, data, err = s.ReadFile(fileID); err != nil {
				http.Error(w, err.Error(), http.StatusNotFound)
				return
			}
		}
		reqGroup := strings.TrimSpace(r.URL.Query().Get("group_id"))
		if rec.GroupID != "" && rec.GroupID != "public" && reqGroup != rec.GroupID {
			http.Error(w, "forbidden: group mismatch", http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok":          true,
			"file":        rec,
			"data_base64": base64.StdEncoding.EncodeToString(data),
		})
	case path == "/api/refresh" && r.Method == http.MethodPost:
		var req struct {
			GroupID string `json:"group_id"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}
		groupID := strings.TrimSpace(req.GroupID)
		s.mu.RLock()
		peerStream := s.peerStream
		s.mu.RUnlock()
		if peerStream == nil {
			http.Error(w, "drive: no peer connection configured", http.StatusNotImplemented)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
		defer cancel()
		conns, done, err := peerStream(ctx, groupID)
		if err != nil {
			http.Error(w, "drive: no online group peer: "+err.Error(), http.StatusBadGateway)
			return
		}
		defer done()
		// Iterate peers until one holds the group's table: a peer outside
		// the group answers an empty list and would silently merge zero.
		added := 0
		for _, conn := range conns {
			n, serr := s.SyncFileTable(conn, groupID)
			if serr != nil {
				continue
			}
			added += n
			if added > 0 {
				break
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "added": added, "files": s.ListGroupFiles(groupID)})
	case path == "/api/confirm_replica" && r.Method == http.MethodPost:
		var req struct {
			FileID string `json:"file_id"`
			PeerID string `json:"peer_id"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 16*1024)).Decode(&req); err != nil {
			http.Error(w, "invalid confirm json", http.StatusBadRequest)
			return
		}
		if err := s.MarkReplicaConfirmed(req.FileID, req.PeerID); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
	case path == "/api/revoke_replica" && r.Method == http.MethodPost:
		var req struct {
			FileID string `json:"file_id"`
			PeerID string `json:"peer_id"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 16*1024)).Decode(&req); err != nil {
			http.Error(w, "invalid revoke json", http.StatusBadRequest)
			return
		}
		if err := s.RevokeReplicaPeer(req.FileID, req.PeerID); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
	case path == "/api/health" && r.Method == http.MethodGet:
		target := 2
		if raw := strings.TrimSpace(r.URL.Query().Get("target")); raw != "" {
			if n, err := strconv.Atoi(raw); err == nil && n > 0 {
				target = n
			}
		}
		used, maxBytes := s.StorageUsage()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok":          true,
			"used_bytes":  used,
			"quota_bytes": maxBytes,
			"files":       s.CheckReplicaHealth(target),
		})
	case path == "/api/delete" && r.Method == http.MethodPost:
		var req struct {
			FileID string `json:"file_id"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 16*1024)).Decode(&req); err != nil || strings.TrimSpace(req.FileID) == "" {
			http.Error(w, "invalid delete json", http.StatusBadRequest)
			return
		}
		if !s.DeleteFile(req.FileID) {
			http.Error(w, "file not found", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
	default:
		http.NotFound(w, r)
	}
}
