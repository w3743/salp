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

// PublicGroupID is the canonical group id for files stored without an explicit
// group. Empty group ids are normalized to it so a wire list can never scan
// across groups.
const PublicGroupID = "public"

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
	// UpdatedAt is the last-writer-wins version (Unix milliseconds) used to
	// merge file tables between peers.
	UpdatedAt int64 `json:"updated_at,omitempty"`
	// Deleted marks a deletion tombstone. Tombstones are kept in the manifest
	// so the deletion propagates and cannot be resurrected by a stale peer.
	Deleted   bool  `json:"deleted,omitempty"`
	DeletedAt int64 `json:"deleted_at,omitempty"`
}

// EffectiveGroup returns the normalized group id of the record.
func (r FileRecord) EffectiveGroup() string { return normalizeGroupID(r.GroupID) }

func normalizeGroupID(g string) string {
	g = strings.TrimSpace(g)
	if g == "" {
		return PublicGroupID
	}
	return g
}

// fileKey is the identity of a group-directory entry. The content-addressed
// FileID (the whole-file SHA-256) is shared across groups, but each group owns
// an independent record (name, deletion tombstone, replica confirmations).
type fileKey struct {
	groupID string
	fileID  string
}

func recordKey(groupID, fileID string) fileKey {
	return fileKey{
		groupID: normalizeGroupID(groupID),
		fileID:  strings.ToLower(strings.TrimSpace(fileID)),
	}
}

func cloneRecord(r FileRecord) FileRecord {
	out := r
	out.ChunkHashes = append([]string(nil), r.ChunkHashes...)
	out.ConfirmedPeers = append([]string(nil), r.ConfirmedPeers...)
	if r.Replicas != nil {
		out.Replicas = make(map[string][]string, len(r.Replicas))
		for k, v := range r.Replicas {
			out.Replicas[k] = append([]string(nil), v...)
		}
	}
	return out
}

type driveWireRequest struct {
	Op      string   `json:"op"` // "put_chunk" | "get_chunk" | "list" | "has_chunks"
	GroupID string   `json:"group_id,omitempty"`
	PeerID  string   `json:"peer_id,omitempty"`
	Hash    string   `json:"hash,omitempty"`
	Data64  string   `json:"data_b64,omitempty"`
	Hashes  []string `json:"hashes,omitempty"`
}

// ErrQuotaExceeded is returned when storing a file would exceed the configured
// local storage limit.
var ErrQuotaExceeded = errors.New("drive: storage quota exceeded")

// errAmbiguousFile is returned by legacy group-less lookups when the same
// file_id exists as directory entries in more than one group.
var errAmbiguousFile = errors.New("drive: file exists in multiple groups; specify group_id")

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
	files         map[fileKey]FileRecord
	// chunkGroups maps a chunk hash to the set of groups that may read it.
	// A chunk is readable over the wire only for groups listed here.
	chunkGroups map[string]map[string]bool
	relays      []string
	// peerStream opens group-stream connections to the online peers; nil
	// until the node wires it (SALP #107 follow-up).
	peerStream func(ctx context.Context, groupID string) ([]net.Conn, func(), error)
	// Periodic background file-table sync state (see background.go).
	syncCancel context.CancelFunc
	syncDone   chan struct{}
	syncGroups func() []string
	// uploadMu guards uploads, the in-flight streaming upload sessions.
	// Lock order when both are needed: uploadMu first, then s.mu.
	uploadMu sync.Mutex
	uploads  map[string]*uploadSession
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
		files:         make(map[fileKey]FileRecord),
		chunkGroups:   make(map[string]map[string]bool),
		relays:        append([]string(nil), relays...),
		maxChunkBytes: 64 << 20,
	}
}

func (s *Service) Manifest() *pb.PluginManifest { return Manifest() }

// SetWireAuthorizer installs the authorization predicate checked for every
// inbound wire request (list, get_chunk, put_chunk, has_chunks). Without an
// authorizer every wire request is rejected.
func (s *Service) SetWireAuthorizer(fn func(groupID, peerID string) bool) {
	s.mu.Lock()
	s.wireAuth = fn
	s.mu.Unlock()
}

// WireAllows reports whether peerID is authorized to use the wire in
// groupID according to the configured authorizer. It is used by the node-side
// peer dialer to restrict replica/refresh candidates to same-group members.
func (s *Service) WireAllows(groupID, peerID string) bool {
	groupID = normalizeGroupID(groupID)
	peerID = strings.TrimSpace(peerID)
	if groupID == "" || peerID == "" {
		return false
	}
	s.mu.RLock()
	auth := s.wireAuth
	s.mu.RUnlock()
	if auth == nil {
		return false
	}
	return auth(groupID, peerID)
}

// SetChunkQuota caps the in-memory+on-disk chunk cache bytes (SALP-M14 item
// 2); a non-positive value disables the cap. Eviction is oldest-first.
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
		if f.Deleted {
			continue
		}
		total += f.Size
	}
	return total
}

func (s *Service) checkQuotaLocked(groupID, fileID string, incoming int64) error {
	if s.maxBytes <= 0 {
		return nil
	}
	if prev, exists := s.files[recordKey(groupID, fileID)]; exists && !prev.Deleted {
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

func (s *Service) grantChunkGroupLocked(groupID, hash string) (changed bool) {
	g := normalizeGroupID(groupID)
	if s.chunkGroups == nil {
		s.chunkGroups = make(map[string]map[string]bool)
	}
	if s.chunkGroups[hash] == nil {
		s.chunkGroups[hash] = make(map[string]bool)
	}
	if s.chunkGroups[hash][g] {
		return false
	}
	s.chunkGroups[hash][g] = true
	return true
}

// groupOwnsChunkLocked reports whether hash belongs to groupID: either the
// chunk was delivered for that group via put_chunk or a live file record of
// the group references it. Callers must hold s.mu (read or write).
func (s *Service) groupOwnsChunkLocked(groupID, hash string) bool {
	g := normalizeGroupID(groupID)
	if m, ok := s.chunkGroups[hash]; ok && m[g] {
		return true
	}
	for _, rec := range s.files {
		if rec.Deleted || normalizeGroupID(rec.GroupID) != g {
			continue
		}
		for _, ch := range rec.ChunkHashes {
			if strings.EqualFold(ch, hash) {
				return true
			}
		}
	}
	return false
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
	groupID = normalizeGroupID(groupID)
	name := SanitizeFilename(rawName)
	chunks := Split(data, DefaultChunkSize)
	totalSum := sha256.Sum256(data)
	fileID := hex.EncodeToString(totalSum[:])
	hashes := make([]string, 0, len(chunks))

	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkQuotaLocked(groupID, fileID, int64(len(data))); err != nil {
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
		s.grantChunkGroupLocked(groupID, c.SHA256)
		hashes = append(hashes, c.SHA256)
	}
	s.enforceChunkCapLocked()
	var plan map[string][]string
	if len(s.relays) > 0 && replicasPerChunk > 0 {
		plan = ReplicaPlan(chunks, s.relays, replicasPerChunk)
	}
	now := time.Now()
	rec := FileRecord{
		FileID:      fileID,
		GroupID:     groupID,
		Name:        name,
		Size:        int64(len(data)),
		SHA256:      fileID,
		ChunkHashes: hashes,
		Replicas:    plan,
		LocalSaved:  true,
		CreatedAt:   now.Unix(),
		UpdatedAt:   now.UnixMilli(),
	}
	key := recordKey(groupID, fileID)
	prev, hadPrev := s.files[key]
	if hadPrev && !prev.Deleted {
		rec.CreatedAt = prev.CreatedAt
		rec.ConfirmedPeers = append([]string(nil), prev.ConfirmedPeers...)
	}
	s.files[key] = rec
	if err := s.persistManifestLocked(); err != nil {
		if hadPrev {
			s.files[key] = prev
		} else {
			delete(s.files, key)
		}
		return FileRecord{}, err
	}
	return cloneRecord(rec), nil
}

// ReadFileInGroup reassembles and hash-verifies the group's copy of a stored
// file. The lookup is keyed by (group_id, file_id), so the same content stored
// in another group is a different directory entry with its own name/lifecycle.
func (s *Service) ReadFileInGroup(groupID, fileID string) (FileRecord, []byte, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	rec, ok := s.files[recordKey(groupID, fileID)]
	if !ok || rec.Deleted {
		return FileRecord{}, nil, fmt.Errorf("drive: unknown file %q in group %q", fileID, normalizeGroupID(groupID))
	}
	out, err := s.reassembleRecordLocked(rec)
	if err != nil {
		return FileRecord{}, nil, err
	}
	return cloneRecord(rec), out, nil
}

// reassembleRecordLocked reads every chunk of rec from local storage and
// verifies the reassembled whole-file SHA-256. Callers must hold s.mu.
func (s *Service) reassembleRecordLocked(rec FileRecord) ([]byte, error) {
	chunks := make([]Chunk, 0, len(rec.ChunkHashes))
	var off int64
	for i, h := range rec.ChunkHashes {
		data, exists, err := s.loadChunkLocked(h)
		if err != nil {
			return nil, err
		}
		if !exists {
			return nil, fmt.Errorf("drive: missing chunk %s", h)
		}
		chunks = append(chunks, Chunk{
			Index: i, Offset: off, Size: len(data), SHA256: h, Data: data,
		})
		off += int64(len(data))
	}
	out, err := Reassemble(chunks)
	if err != nil {
		return nil, err
	}
	return out, nil
}

// ReadFile is the legacy single-record lookup. It only succeeds when fileID
// identifies exactly one directory entry across all groups; callers that know
// the group must use ReadFileInGroup instead of guessing.
func (s *Service) ReadFile(fileID string) (FileRecord, []byte, error) {
	fileID = strings.ToLower(strings.TrimSpace(fileID))
	s.mu.RLock()
	defer s.mu.RUnlock()
	rec, err := s.soleRecordLocked(fileID)
	if err != nil {
		return FileRecord{}, nil, err
	}
	if rec.Deleted {
		return FileRecord{}, nil, fmt.Errorf("drive: unknown file %q", fileID)
	}
	out, err := s.reassembleRecordLocked(rec)
	if err != nil {
		return FileRecord{}, nil, err
	}
	return cloneRecord(rec), out, nil
}

// ListFiles returns all stored (non-deleted) file records.
func (s *Service) ListFiles() []FileRecord {
	return s.ListGroupFiles("")
}

// ListGroupFiles returns live file records scoped to groupID. An empty
// groupID lists every local record (used by local UI/TUI); the wire "list" op
// requires an explicit group and never reaches this cross-group path.
// Tombstoned records are never listed.
func (s *Service) ListGroupFiles(groupID string) []FileRecord {
	groupID = strings.TrimSpace(groupID)
	want := normalizeGroupID(groupID)
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]FileRecord, 0, len(s.files))
	for _, f := range s.files {
		if f.Deleted {
			continue
		}
		if groupID == "" || normalizeGroupID(f.GroupID) == want {
			out = append(out, cloneRecord(f))
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].FileID != out[j].FileID {
			return out[i].FileID < out[j].FileID
		}
		return out[i].EffectiveGroup() < out[j].EffectiveGroup()
	})
	return out
}

// listGroupRecordsForSync returns every record of groupID, including
// tombstones, for the wire file table. Tombstones must be transmitted so a
// deletion on one node converges on peers instead of being resurrected by the
// missing record; local listings use ListGroupFiles which hides them.
func (s *Service) listGroupRecordsForSync(groupID string) []FileRecord {
	want := normalizeGroupID(groupID)
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]FileRecord, 0, len(s.files))
	for _, f := range s.files {
		if normalizeGroupID(f.GroupID) != want {
			continue
		}
		out = append(out, cloneRecord(f))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].FileID < out[j].FileID })
	return out
}

// releaseChunksOnDeleteLocked drops the deleted record's group claim on each
// referenced chunk (unless another live record of the same group still needs
// it) and detaches orphaned chunks from the in-memory cache. It returns the
// orphaned hashes instead of deleting their files so the caller can persist
// the tombstone and updated chunk grants first; a failed manifest write can
// then be rolled back without losing chunk bytes. Callers must hold s.mu for
// writing.
func (s *Service) releaseChunksOnDeleteLocked(rec FileRecord) []string {
	g := normalizeGroupID(rec.GroupID)
	var orphans []string
	queued := make(map[string]bool)
	for _, raw := range rec.ChunkHashes {
		h := strings.ToLower(strings.TrimSpace(raw))
		if !isHexSHA256(h) {
			continue
		}
		stillUsed := false
		for _, other := range s.files {
			if other.Deleted || normalizeGroupID(other.GroupID) != g {
				continue
			}
			for _, ch := range other.ChunkHashes {
				if strings.EqualFold(ch, h) {
					stillUsed = true
					break
				}
			}
			if stillUsed {
				break
			}
		}
		if stillUsed {
			continue
		}
		if m, ok := s.chunkGroups[h]; ok {
			delete(m, g)
			if len(m) == 0 {
				delete(s.chunkGroups, h)
			}
		}
		if len(s.chunkGroups[h]) > 0 {
			// Another group still owns this chunk; keep the data.
			continue
		}
		referenced := false
		for _, other := range s.files {
			if other.Deleted {
				continue
			}
			for _, ch := range other.ChunkHashes {
				if strings.EqualFold(ch, h) {
					referenced = true
					break
				}
			}
			if referenced {
				break
			}
		}
		if referenced {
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
		if !queued[h] {
			queued[h] = true
			orphans = append(orphans, h)
		}
	}
	return orphans
}

// removeOrphanChunkFilesLocked removes the on-disk payloads of chunks that
// releaseChunksOnDeleteLocked already detached from memory. It must only be
// called after the manifest carrying the tombstone and the updated grants has
// been persisted. Callers must hold s.mu for writing.
func (s *Service) removeOrphanChunkFilesLocked(orphans []string) {
	if s.storeDir == "" {
		return
	}
	for _, h := range orphans {
		_ = os.Remove(filepath.Join(s.storeDir, driveChunksDir, h))
	}
}

// driveChunkState is a rollback snapshot of the in-memory chunk cache and
// group grants taken before a destructive directory mutation.
type driveChunkState struct {
	chunks map[string][]byte
	order  []string
	groups map[string]map[string]bool
}

func (s *Service) snapshotChunkStateLocked() driveChunkState {
	chunks := make(map[string][]byte, len(s.chunks))
	for h, d := range s.chunks {
		chunks[h] = d
	}
	order := append([]string(nil), s.chunkOrder...)
	groups := make(map[string]map[string]bool, len(s.chunkGroups))
	for h, m := range s.chunkGroups {
		cp := make(map[string]bool, len(m))
		for g, ok := range m {
			cp[g] = ok
		}
		groups[h] = cp
	}
	return driveChunkState{chunks: chunks, order: order, groups: groups}
}

func (s *Service) restoreChunkStateLocked(snap driveChunkState) {
	s.chunks = snap.chunks
	s.chunkOrder = snap.order
	s.chunkGroups = snap.groups
}

// DeleteFileInGroup tombstones groupID's record for fileID so the deletion
// propagates to same-group peers and survives restarts. Other groups that hold
// identical content keep their own records and readable chunks. It returns
// false when the group record is unknown or already deleted.
func (s *Service) DeleteFileInGroup(groupID, fileID string) bool {
	fileID = strings.ToLower(strings.TrimSpace(fileID))
	if fileID == "" {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	key := recordKey(groupID, fileID)
	rec, ok := s.files[key]
	if !ok || rec.Deleted {
		return false
	}
	return s.deleteRecordLocked(key, rec)
}

// deleteRecordLocked writes the tombstone for key and releases only this
// group's claims. Callers must hold s.mu for writing.
func (s *Service) deleteRecordLocked(key fileKey, rec FileRecord) bool {
	prev := rec
	chunkSnap := s.snapshotChunkStateLocked()
	now := time.Now().UnixMilli()
	rec.Deleted = true
	rec.DeletedAt = now
	rec.UpdatedAt = now
	rec.LocalSaved = false
	rec.ConfirmedPeers = nil
	rec.Replicas = nil
	s.files[key] = rec
	orphans := s.releaseChunksOnDeleteLocked(prev)
	if err := s.persistManifestLocked(); err != nil {
		// The manifest still holds the live record and old chunk grants; the
		// chunk files were not removed yet. Restore the full in-memory state
		// so the failed delete is a no-op.
		s.files[key] = prev
		s.restoreChunkStateLocked(chunkSnap)
		return false
	}
	// The tombstone and updated chunk references are durable now; only then
	// reclaim payloads no live record or group can reference anymore.
	s.removeOrphanChunkFilesLocked(orphans)
	return true
}

// DeleteFile is the legacy group-less delete. It refuses to guess when the
// same content exists as directory entries in more than one group.
func (s *Service) DeleteFile(fileID string) bool {
	fileID = strings.ToLower(strings.TrimSpace(fileID))
	if fileID == "" {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, err := s.soleRecordLocked(fileID)
	if err != nil || rec.Deleted {
		return false
	}
	return s.deleteRecordLocked(recordKey(rec.GroupID, fileID), rec)
}

// Serve handles /salp/official/drive/1.0 chunk/list requests over net.Conn.
// The peer identity is taken from the authenticated stream (conn implements
// PeerID() string); request payloads can never assert their own identity.
func (s *Service) Serve(ctx context.Context, conn net.Conn) error {
	defer conn.Close()
	r := bufio.NewReader(conn)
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
			resp = s.handleWire(conn, req)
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

// PeerIDOfConn extracts the authenticated peer identity carried by a stream.
// Plain net.Conn values (tests, pipes) carry no identity and yield "".
func PeerIDOfConn(conn net.Conn) string {
	if conn == nil {
		return ""
	}
	if p, ok := conn.(interface{ PeerID() string }); ok {
		return strings.TrimSpace(p.PeerID())
	}
	return ""
}

func (s *Service) handleWire(conn net.Conn, req driveWireRequest) map[string]any {
	return s.handleWireRequest(PeerIDOfConn(conn), req)
}

// handleWireRequest enforces the wire policy: an explicit non-empty group_id,
// an authenticated peer identity, an installed authorizer, and group-scoped
// chunk ownership for every chunk operation.
func (s *Service) handleWireRequest(peerID string, req driveWireRequest) map[string]any {
	op := strings.ToLower(strings.TrimSpace(req.Op))
	groupID := strings.TrimSpace(req.GroupID)
	peerID = strings.TrimSpace(peerID)
	switch op {
	case "list", "get_chunk", "put_chunk", "has_chunks":
	default:
		return map[string]any{"ok": false, "error": "unknown op"}
	}
	if groupID == "" {
		return map[string]any{"ok": false, "error": "unauthorized: group_id required"}
	}
	if peerID == "" {
		return map[string]any{"ok": false, "error": "unauthorized: peer identity required"}
	}
	s.mu.RLock()
	auth := s.wireAuth
	s.mu.RUnlock()
	if auth == nil {
		return map[string]any{"ok": false, "error": "unauthorized: wire authorizer not configured"}
	}
	if !auth(groupID, peerID) {
		return map[string]any{"ok": false, "error": "unauthorized"}
	}
	switch op {
	case "put_chunk":
		data, err := base64.StdEncoding.DecodeString(req.Data64)
		if err != nil || len(data) == 0 {
			return map[string]any{"ok": false, "error": "invalid chunk data"}
		}
		reqHash := strings.ToLower(strings.TrimSpace(req.Hash))
		if !isHexSHA256(reqHash) {
			return map[string]any{"ok": false, "error": "invalid chunk hash"}
		}
		sum := sha256.Sum256(data)
		got := hex.EncodeToString(sum[:])
		if reqHash != got {
			return map[string]any{"ok": false, "error": "chunk hash mismatch"}
		}
		s.mu.Lock()
		if s.maxChunkBytes > 0 && int64(len(data)) > s.maxChunkBytes {
			s.mu.Unlock()
			return map[string]any{"ok": false, "error": ErrQuotaExceeded.Error()}
		}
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
		dirty := s.grantChunkGroupLocked(groupID, got)
		s.enforceChunkCapLocked()
		if dirty {
			_ = s.persistManifestLocked()
		}
		s.mu.Unlock()
		return map[string]any{"ok": true, "hash": got}
	case "get_chunk":
		h := strings.ToLower(strings.TrimSpace(req.Hash))
		if !isHexSHA256(h) {
			return map[string]any{"ok": false, "error": "invalid hash"}
		}
		s.mu.RLock()
		owned := s.groupOwnsChunkLocked(groupID, h)
		var data []byte
		var ok bool
		var err error
		if owned {
			data, ok, err = s.loadChunkLocked(h)
		}
		s.mu.RUnlock()
		if !owned || (!ok && err == nil) {
			return map[string]any{"ok": false, "error": "chunk not found"}
		}
		if err != nil {
			return map[string]any{"ok": false, "error": "chunk unavailable"}
		}
		return map[string]any{"ok": true, "hash": h, "data_b64": base64.StdEncoding.EncodeToString(data)}
	case "has_chunks":
		if len(req.Hashes) == 0 || len(req.Hashes) > 4096 {
			return map[string]any{"ok": false, "error": "invalid hash list"}
		}
		held := make([]string, 0, len(req.Hashes))
		missing := make([]string, 0)
		s.mu.RLock()
		for _, raw := range req.Hashes {
			h := strings.ToLower(strings.TrimSpace(raw))
			if !isHexSHA256(h) || !s.groupOwnsChunkLocked(groupID, h) {
				missing = append(missing, h)
				continue
			}
			data, ok, err := s.loadChunkLocked(h)
			if err != nil || !ok {
				missing = append(missing, h)
				continue
			}
			sum := sha256.Sum256(data)
			if hex.EncodeToString(sum[:]) != h {
				missing = append(missing, h)
				continue
			}
			held = append(held, h)
		}
		s.mu.RUnlock()
		return map[string]any{"ok": true, "held": held, "missing": missing}
	case "list":
		return map[string]any{"ok": true, "files": s.listGroupRecordsForSync(groupID)}
	}
	return map[string]any{"ok": false, "error": "unknown op"}
}

// CallStream sends one drive request over conn and decodes the response.
func CallStream(conn net.Conn, op, hash string, data []byte) (map[string]any, error) {
	return CallStreamGroup(conn, op, "", hash, data)
}

// CallStreamGroup sends one drive request scoped to groupID over conn.
func CallStreamGroup(conn net.Conn, op, groupID, hash string, data []byte) (map[string]any, error) {
	return callWire(conn, driveWireRequest{Op: op, GroupID: groupID, Hash: hash, Data64: encodeB64(data)})
}

func encodeB64(data []byte) string {
	if len(data) == 0 {
		return ""
	}
	return base64.StdEncoding.EncodeToString(data)
}

func callWire(conn net.Conn, req driveWireRequest) (map[string]any, error) {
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

// soleRecordLocked returns the only record carrying fileID across all groups,
// including tombstones. Zero or multiple matches are errors so legacy
// group-less callers can never touch the wrong group's directory entry.
// Callers must hold s.mu (read or write).
func (s *Service) soleRecordLocked(fileID string) (FileRecord, error) {
	fileID = strings.ToLower(strings.TrimSpace(fileID))
	found := 0
	var rec FileRecord
	for _, candidate := range s.files {
		if candidate.FileID != fileID {
			continue
		}
		found++
		rec = candidate
	}
	switch found {
	case 0:
		return FileRecord{}, fmt.Errorf("drive: unknown file %q", fileID)
	case 1:
		return rec, nil
	default:
		return FileRecord{}, fmt.Errorf("%w: %q", errAmbiguousFile, fileID)
	}
}

// getRecordInGroup returns the directory record keyed by (groupID, fileID)
// without loading chunks; peer-only records (LocalSaved=false) and tombstones
// are included so callers can inspect their state.
func (s *Service) getRecordInGroup(groupID, fileID string) (FileRecord, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	rec, ok := s.files[recordKey(groupID, fileID)]
	if !ok {
		return FileRecord{}, false
	}
	return cloneRecord(rec), true
}

// getRecord is the legacy group-less lookup: it returns the record only when
// fileID exists in exactly one group (live or tombstone).
func (s *Service) getRecord(fileID string) (FileRecord, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	rec, err := s.soleRecordLocked(fileID)
	if err != nil {
		return FileRecord{}, false
	}
	return cloneRecord(rec), true
}

// soleLiveRecord returns fileID's record for legacy group-less callers. It
// returns errAmbiguousFile (wrapped) when the same content is a directory
// entry in several groups, and the usual unknown-file error for a tombstone.
func (s *Service) soleLiveRecord(fileID string) (FileRecord, error) {
	fileID = strings.ToLower(strings.TrimSpace(fileID))
	s.mu.RLock()
	rec, err := s.soleRecordLocked(fileID)
	s.mu.RUnlock()
	if err != nil {
		return FileRecord{}, err
	}
	if rec.Deleted {
		return FileRecord{}, fmt.Errorf("drive: unknown file %q", fileID)
	}
	return cloneRecord(rec), nil
}

// resolveDownloadRecordLocked resolves the record a download request refers
// to. A non-empty group_id selects exactly that group's entry. With an empty
// group_id, the public entry is tried first (legacy clients), then the
// fileID is accepted only when it names a single record across all groups.
// ambiguous reports that several groups carry fileID but none was selected.
func (s *Service) resolveDownloadRecordLocked(fileID, reqGroup string) (rec FileRecord, ok, ambiguous bool) {
	fileID = strings.ToLower(strings.TrimSpace(fileID))
	if g := strings.TrimSpace(reqGroup); g != "" {
		if rec, ok = s.files[recordKey(g, fileID)]; ok {
			return rec, true, false
		}
	}
	if rec, ok = s.files[recordKey(PublicGroupID, fileID)]; ok {
		return rec, true, false
	}
	if r, err := s.soleRecordLocked(fileID); err == nil {
		return r, true, false
	} else if errors.Is(err, errAmbiguousFile) {
		return FileRecord{}, false, true
	}
	return FileRecord{}, false, false
}

// ServeHTTP serves the official Drive plugin workspace mounted at /p/drive/.
func (s *Service) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimPrefix(r.URL.Path, "/p/drive")
	if path == "" {
		path = "/"
	}
	switch {
	case path == "/api/upload/stream/init" && r.Method == http.MethodPost:
		s.handleStreamInit(w, r)
	case path == "/api/upload/stream/chunk" && r.Method == http.MethodPut:
		s.handleStreamChunk(w, r)
	case path == "/api/upload/stream/status" && r.Method == http.MethodGet:
		s.handleStreamStatus(w, r)
	case path == "/api/upload/stream/complete" && r.Method == http.MethodPost:
		s.handleStreamComplete(w, r)
	case path == "/api/upload/stream" && r.Method == http.MethodDelete:
		s.handleStreamAbort(w, r)
	case path == "/api/download/stream" && r.Method == http.MethodGet:
		s.handleDownloadStream(w, r)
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
		_ = json.NewEncoder(w).Encode(s.uploadResponse(r.Context(), rec, req.Replicas))
	case path == "/api/download" && r.Method == http.MethodGet:
		fileID := strings.TrimSpace(r.URL.Query().Get("file_id"))
		if fileID == "" {
			http.Error(w, "missing file_id", http.StatusBadRequest)
			return
		}
		reqGroup := strings.TrimSpace(r.URL.Query().Get("group_id"))
		s.mu.RLock()
		rec0, ok0, ambiguous := s.resolveDownloadRecordLocked(fileID, reqGroup)
		s.mu.RUnlock()
		if !ok0 {
			if ambiguous {
				http.Error(w, "forbidden: group_id required", http.StatusForbidden)
				return
			}
			http.Error(w, "drive: unknown file "+fileID, http.StatusNotFound)
			return
		}
		if rec0.Deleted {
			http.Error(w, "drive: unknown file "+fileID, http.StatusNotFound)
			return
		}
		if !downloadGroupAllowed(rec0, reqGroup) {
			http.Error(w, "forbidden: group mismatch", http.StatusForbidden)
			return
		}
		groupID := rec0.EffectiveGroup()
		rec, data, err := s.ReadFileInGroup(groupID, fileID)
		if err != nil {
			// List-first design (SALP #107 follow-up): content is pulled from
			// group peers only when clicked and the local store lacks it.
			ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
			rec, data, err = s.FetchFileInGroup(ctx, groupID, fileID)
			cancel()
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadGateway)
				return
			}
		}
		if !downloadGroupAllowed(rec, reqGroup) {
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
		// The same merge path as the background sync loop: dial online
		// same-group peers, merge with LWW + deletion tombstones.
		groupID := strings.TrimSpace(req.GroupID)
		s.mu.RLock()
		hasDialer := s.peerStream != nil
		s.mu.RUnlock()
		if !hasDialer {
			http.Error(w, "drive: no peer connection configured", http.StatusNotImplemented)
			return
		}
		total, err := s.SyncGroupFromPeers(r.Context(), groupID)
		if err != nil {
			http.Error(w, "drive: "+err.Error(), http.StatusBadGateway)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok":      true,
			"added":   total.Added,
			"updated": total.Updated,
			"deleted": total.Deleted,
			"files":   s.ListGroupFiles(groupID),
		})
	case path == "/api/confirm_replica" && r.Method == http.MethodPost:
		var req struct {
			FileID  string `json:"file_id"`
			GroupID string `json:"group_id"`
			PeerID  string `json:"peer_id"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 16*1024)).Decode(&req); err != nil {
			http.Error(w, "invalid confirm json", http.StatusBadRequest)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
		var err error
		if strings.TrimSpace(req.GroupID) != "" {
			err = s.VerifyReplicaPeerInGroup(ctx, req.GroupID, req.FileID, req.PeerID)
		} else {
			err = s.VerifyReplicaPeer(ctx, req.FileID, req.PeerID)
		}
		cancel()
		if err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "verified_peer": strings.TrimSpace(req.PeerID)})
	case path == "/api/revoke_replica" && r.Method == http.MethodPost:
		var req struct {
			FileID  string `json:"file_id"`
			GroupID string `json:"group_id"`
			PeerID  string `json:"peer_id"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 16*1024)).Decode(&req); err != nil {
			http.Error(w, "invalid revoke json", http.StatusBadRequest)
			return
		}
		var err error
		if strings.TrimSpace(req.GroupID) != "" {
			err = s.RevokeReplicaPeerInGroup(req.GroupID, req.FileID, req.PeerID)
		} else {
			err = s.RevokeReplicaPeer(req.FileID, req.PeerID)
		}
		if err != nil {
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
		health := s.CheckReplicaHealth(target)
		s.mu.RLock()
		peerStream := s.peerStream
		s.mu.RUnlock()
		if peerStream != nil {
			ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
			health = s.CheckReplicaHealthLive(ctx, target)
			cancel()
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok":          true,
			"used_bytes":  used,
			"quota_bytes": maxBytes,
			"files":       health,
		})
	case path == "/api/delete" && r.Method == http.MethodPost:
		var req struct {
			FileID  string `json:"file_id"`
			GroupID string `json:"group_id"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 16*1024)).Decode(&req); err != nil || strings.TrimSpace(req.FileID) == "" {
			http.Error(w, "invalid delete json", http.StatusBadRequest)
			return
		}
		deleted := false
		if strings.TrimSpace(req.GroupID) != "" {
			deleted = s.DeleteFileInGroup(req.GroupID, req.FileID)
		} else {
			deleted = s.DeleteFile(req.FileID)
		}
		if !deleted {
			http.Error(w, "file not found", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
	default:
		http.NotFound(w, r)
	}
}

// downloadGroupAllowed enforces the record's group boundary for downloads.
// The built-in public group tolerates an omitted group_id for compatibility.
func downloadGroupAllowed(rec FileRecord, reqGroup string) bool {
	g := rec.EffectiveGroup()
	reqGroup = strings.TrimSpace(reqGroup)
	if reqGroup == g {
		return true
	}
	if g == PublicGroupID && reqGroup == "" {
		return true
	}
	return false
}

// uploadResponse optionally replicates the freshly stored file to online
// same-group peers and returns the refreshed record.
func (s *Service) uploadResponse(ctx context.Context, rec FileRecord, replicas int) map[string]any {
	resp := map[string]any{"ok": true, "file": rec}
	s.mu.RLock()
	peerStream := s.peerStream
	s.mu.RUnlock()
	if peerStream == nil || replicas <= 0 {
		return resp
	}
	rctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	confirmed, err := s.ReplicateFileInGroup(rctx, rec.GroupID, rec.FileID, replicas)
	if fresh, ok := s.getRecordInGroup(rec.GroupID, rec.FileID); ok {
		resp["file"] = cloneRecord(fresh)
	}
	if len(confirmed) > 0 {
		resp["replicated_to"] = confirmed
	}
	if err != nil {
		resp["replication_error"] = err.Error()
	}
	return resp
}
