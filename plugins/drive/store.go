package drive

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

const (
	driveManifestFile = "manifest.json"
	driveChunksDir    = "chunks"
)

type driveManifestDisk struct {
	Version int `json:"version"`
	// Files is the legacy v1/v2 layout keyed by bare file_id. It is still read
	// for backward compatibility but never written again: it cannot represent
	// the same content belonging to directory entries in several groups.
	Files map[string]FileRecord `json:"files,omitempty"`
	// Records is the v3 layout: one entry per (group_id, file_id). The same
	// content FileID may appear once per group with independent name, replica
	// confirmations and deletion tombstone.
	Records []FileRecord `json:"records,omitempty"`
	// ChunkGroups persists which groups may read each chunk (grants created
	// by put_chunk before the corresponding file record arrives).
	ChunkGroups map[string][]string `json:"chunk_groups,omitempty"`
}

func isHexSHA256(s string) bool {
	if len(s) != 64 {
		return false
	}
	b, err := hex.DecodeString(s)
	return err == nil && hex.EncodeToString(b) == s
}

func atomicWriteFile(path string, data []byte, perm os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".drive-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// ConfigureStore enables durable on-disk persistence for file manifests and
// content-addressed chunks under dir. Existing records in manifest.json are
// loaded immediately; chunk payloads are loaded on demand with SHA-256 checks.
// LocalSaved is recomputed from the chunks actually present on disk: a record
// that is only known from a peer's file table (LocalSaved=false) must never
// become "locally saved" just because the process restarted.
func (s *Service) ConfigureStore(dir string) error {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return errors.New("drive: store directory required")
	}
	chunksPath := filepath.Join(dir, driveChunksDir)
	if err := os.MkdirAll(chunksPath, 0o700); err != nil {
		return err
	}
	manifestPath := filepath.Join(dir, driveManifestFile)
	files := make(map[fileKey]FileRecord)
	groups := make(map[string]map[string]bool)
	s.mu.RLock()
	for id, rec := range s.files {
		if !rec.Deleted {
			files[id] = rec
		}
	}
	s.mu.RUnlock()
	raw, err := os.ReadFile(manifestPath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	hasManifest := err == nil
	if hasManifest {
		var loaded driveManifestDisk
		if err := json.Unmarshal(raw, &loaded); err != nil {
			return fmt.Errorf("drive: corrupt manifest: %w", err)
		}
		addRecord := func(rec FileRecord) {
			id := strings.ToLower(strings.TrimSpace(rec.FileID))
			if !isHexSHA256(id) {
				return
			}
			rec.FileID = id
			rec.GroupID = normalizeGroupID(rec.GroupID)
			key := recordKey(rec.GroupID, id)
			if rec.Deleted {
				rec.LocalSaved = false
				files[key] = rec
				return
			}
			saved := len(rec.ChunkHashes) > 0
			for _, h := range rec.ChunkHashes {
				h = strings.ToLower(strings.TrimSpace(h))
				if !isHexSHA256(h) {
					saved = false
					break
				}
				data, rerr := os.ReadFile(filepath.Join(chunksPath, h))
				if rerr != nil {
					saved = false
					break
				}
				sum := sha256.Sum256(data)
				if hex.EncodeToString(sum[:]) != h {
					saved = false
					break
				}
			}
			rec.LocalSaved = saved
			files[key] = rec
		}
		// Version 1/2 manifests stored a map keyed by file_id. Import them
		// under their own normalized group.
		for id, rec := range loaded.Files {
			id = strings.ToLower(strings.TrimSpace(id))
			if !isHexSHA256(id) {
				continue
			}
			rec.FileID = id
			addRecord(rec)
		}
		for _, rec := range loaded.Records {
			addRecord(rec)
		}
		for h, gs := range loaded.ChunkGroups {
			for _, g := range gs {
				g = normalizeGroupID(g)
				if groups[h] == nil {
					groups[h] = make(map[string]bool)
				}
				groups[h][g] = true
			}
		}
	}
	// Derive group claims from live records so version-1 manifests (which
	// carried no chunk_groups) keep working.
	for _, rec := range files {
		if rec.Deleted {
			continue
		}
		g := normalizeGroupID(rec.GroupID)
		for _, rawHash := range rec.ChunkHashes {
			h := strings.ToLower(strings.TrimSpace(rawHash))
			if !isHexSHA256(h) {
				continue
			}
			if groups[h] == nil {
				groups[h] = make(map[string]bool)
			}
			groups[h][g] = true
		}
	}
	s.mu.Lock()
	s.storeDir = dir
	for key, rec := range files {
		s.files[key] = rec
	}
	for h, gs := range groups {
		if s.chunkGroups[h] == nil {
			s.chunkGroups[h] = make(map[string]bool)
		}
		for g := range gs {
			s.chunkGroups[h][g] = true
		}
	}
	s.mu.Unlock()
	return nil
}

func (s *Service) persistChunkLocked(hash string, data []byte) error {
	if s.storeDir == "" {
		return nil
	}
	h := strings.ToLower(hash)
	if !isHexSHA256(h) {
		return fmt.Errorf("drive: invalid chunk hash %q", hash)
	}
	sum := sha256.Sum256(data)
	if hex.EncodeToString(sum[:]) != h {
		return fmt.Errorf("drive: chunk hash mismatch for %s", h)
	}
	return atomicWriteFile(filepath.Join(s.storeDir, driveChunksDir, h), data, 0o600)
}

func (s *Service) loadChunkLocked(hash string) ([]byte, bool, error) {
	h := strings.ToLower(hash)
	if data, ok := s.chunks[h]; ok {
		return data, true, nil
	}
	if s.storeDir == "" {
		return nil, false, nil
	}
	if !isHexSHA256(h) {
		return nil, false, fmt.Errorf("drive: invalid chunk hash %q", hash)
	}
	data, err := os.ReadFile(filepath.Join(s.storeDir, driveChunksDir, h))
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	sum := sha256.Sum256(data)
	if hex.EncodeToString(sum[:]) != h {
		return nil, false, fmt.Errorf("drive: corrupt chunk on disk %s", h)
	}
	return data, true, nil
}

func (s *Service) persistManifestLocked() error {
	if s.storeDir == "" {
		return nil
	}
	records := make([]FileRecord, 0, len(s.files))
	for _, rec := range s.files {
		records = append(records, cloneRecord(rec))
	}
	sort.Slice(records, func(i, j int) bool {
		gi, gj := records[i].EffectiveGroup(), records[j].EffectiveGroup()
		if gi != gj {
			return gi < gj
		}
		return records[i].FileID < records[j].FileID
	})
	disk := driveManifestDisk{
		Version: 3,
		Records: records,
	}
	if len(s.chunkGroups) > 0 {
		disk.ChunkGroups = make(map[string][]string, len(s.chunkGroups))
		for h, gs := range s.chunkGroups {
			if len(gs) == 0 {
				continue
			}
			list := make([]string, 0, len(gs))
			for g := range gs {
				list = append(list, g)
			}
			sort.Strings(list)
			disk.ChunkGroups[h] = list
		}
	}
	raw, err := json.Marshal(disk)
	if err != nil {
		return err
	}
	return atomicWriteFile(filepath.Join(s.storeDir, driveManifestFile), raw, 0o600)
}

// MarkReplicaConfirmed records that remotePeer has confirmed holding every
// chunk of fileID. This is kept strictly separate from LocalSaved so callers
// can distinguish local durability from peer delivery. Callers are responsible
// for verifying the peer actually holds the chunks (see ReplicateFile and
// VerifyReplicaPeer); the HTTP API never calls this directly.
func (s *Service) MarkReplicaConfirmed(fileID, remotePeer string) error {
	fileID = strings.ToLower(strings.TrimSpace(fileID))
	remotePeer = strings.TrimSpace(remotePeer)
	if !isHexSHA256(fileID) || remotePeer == "" {
		return errors.New("drive: invalid file_id or remote peer")
	}
	rec, err := s.soleLiveRecord(fileID)
	if err != nil {
		return err
	}
	return s.MarkReplicaConfirmedInGroup(rec.GroupID, fileID, remotePeer)
}

// MarkReplicaConfirmedInGroup records that remotePeer holds every chunk of
// groupID's directory entry fileID. Other groups with identical content are
// not modified.
func (s *Service) MarkReplicaConfirmedInGroup(groupID, fileID, remotePeer string) error {
	fileID = strings.ToLower(strings.TrimSpace(fileID))
	remotePeer = strings.TrimSpace(remotePeer)
	if !isHexSHA256(fileID) || remotePeer == "" {
		return errors.New("drive: invalid file_id or remote peer")
	}
	key := recordKey(groupID, fileID)
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.files[key]
	if !ok || rec.Deleted {
		return fmt.Errorf("drive: unknown file %q", fileID)
	}
	for _, p := range rec.ConfirmedPeers {
		if p == remotePeer {
			return nil
		}
	}
	prev := rec
	rec.ConfirmedPeers = append(rec.ConfirmedPeers, remotePeer)
	s.files[key] = rec
	if err := s.persistManifestLocked(); err != nil {
		s.files[key] = prev
		return err
	}
	return nil
}
