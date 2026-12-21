package drive

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const (
	driveManifestFile = "manifest.json"
	driveChunksDir    = "chunks"
)

type driveManifestDisk struct {
	Version int                   `json:"version"`
	Files   map[string]FileRecord `json:"files"`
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
	files := make(map[string]FileRecord)
	raw, err := os.ReadFile(manifestPath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err == nil {
		var loaded driveManifestDisk
		if err := json.Unmarshal(raw, &loaded); err != nil {
			return fmt.Errorf("drive: corrupt manifest: %w", err)
		}
		for id, rec := range loaded.Files {
			if isHexSHA256(strings.ToLower(id)) {
				rec.LocalSaved = true
				files[strings.ToLower(id)] = rec
			}
		}
	}
	s.mu.Lock()
	s.storeDir = dir
	for id, rec := range files {
		s.files[id] = rec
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
	disk := driveManifestDisk{
		Version: 1,
		Files:   s.files,
	}
	raw, err := json.Marshal(disk)
	if err != nil {
		return err
	}
	return atomicWriteFile(filepath.Join(s.storeDir, driveManifestFile), raw, 0o600)
}

// MarkReplicaConfirmed records that remotePeer has confirmed holding every
// chunk of fileID. This is kept strictly separate from LocalSaved so callers
// can distinguish local durability from peer delivery.
func (s *Service) MarkReplicaConfirmed(fileID, remotePeer string) error {
	fileID = strings.ToLower(strings.TrimSpace(fileID))
	remotePeer = strings.TrimSpace(remotePeer)
	if !isHexSHA256(fileID) || remotePeer == "" {
		return errors.New("drive: invalid file_id or remote peer")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.files[fileID]
	if !ok {
		return fmt.Errorf("drive: unknown file %q", fileID)
	}
	for _, p := range rec.ConfirmedPeers {
		if p == remotePeer {
			return nil
		}
	}
	rec.ConfirmedPeers = append(rec.ConfirmedPeers, remotePeer)
	s.files[fileID] = rec
	return s.persistManifestLocked()
}
