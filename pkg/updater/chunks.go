package updater

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// ErrChunkNotFound indicates a content-addressed chunk is missing.
var ErrChunkNotFound = errors.New("updater: chunk not found")

// ChunkStore stores plugin artifacts compressed into content-addressed chunks.
// Each chunk is addressed by the lowercase hex SHA-256 of its bytes.
type ChunkStore struct {
	mu      sync.RWMutex
	dir     string
	maxSize int64
}

// OpenChunkStore opens or creates a chunk directory. maxSize bounds a single
// chunk; zero defaults to 4 MiB.
func OpenChunkStore(dir string, maxSize int64) (*ChunkStore, error) {
	if maxSize <= 0 {
		maxSize = 4 << 20
	}
	if dir != "" {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, err
		}
	}
	return &ChunkStore{dir: dir, maxSize: maxSize}, nil
}

// MaxChunkSize returns the configured maximum chunk size in bytes.
func (s *ChunkStore) MaxChunkSize() int64 { return s.maxSize }

// Count returns the number of chunks currently stored. It reports resume
// progress after a timed-out check; a listing failure counts as zero.
func (s *ChunkStore) Count() int {
	if s == nil || s.dir == "" {
		return 0
	}
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return 0
	}
	n := 0
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".chunk") {
			n++
		}
	}
	return n
}

// ValidChunkHash reports whether h is a lowercase/uppercase 64-char hex SHA-256.
func ValidChunkHash(h string) bool {
	if len(h) != 64 {
		return false
	}
	for _, c := range strings.ToLower(h) {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// Put stores data under its SHA-256 and returns the lowercase hex hash.
func (s *ChunkStore) Put(data []byte) (string, error) {
	if int64(len(data)) > s.maxSize {
		return "", fmt.Errorf("updater: chunk exceeds max size %d", s.maxSize)
	}
	sum := sha256.Sum256(data)
	hash := hex.EncodeToString(sum[:])
	if s.dir == "" {
		return hash, nil
	}
	path := filepath.Join(s.dir, hash+".chunk")
	if _, err := os.Stat(path); err == nil {
		return hash, nil
	}
	tmp, err := os.CreateTemp(s.dir, ".chunk-*")
	if err != nil {
		return "", err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		_ = tmp.Close()
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		return "", err
	}
	if err := tmp.Sync(); err != nil {
		return "", err
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}
	if err := os.Chmod(tmpName, 0o600); err != nil {
		return "", err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return "", err
	}
	cleanup = false
	return hash, nil
}

// Get returns the chunk for hash, verifying its content hash on read.
func (s *ChunkStore) Get(hash string) ([]byte, error) {
	hash = strings.ToLower(strings.TrimSpace(hash))
	if !ValidChunkHash(hash) {
		return nil, fmt.Errorf("updater: invalid chunk hash")
	}
	if s.dir == "" {
		return nil, ErrChunkNotFound
	}
	raw, err := os.ReadFile(filepath.Join(s.dir, hash+".chunk"))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, ErrChunkNotFound
		}
		return nil, err
	}
	sum := sha256.Sum256(raw)
	if hex.EncodeToString(sum[:]) != hash {
		return nil, fmt.Errorf("updater: chunk %s failed integrity check", hash)
	}
	if int64(len(raw)) > s.maxSize {
		return nil, fmt.Errorf("updater: stored chunk exceeds max size")
	}
	return raw, nil
}

// Has reports whether a chunk is present in a disk-backed store.
func (s *ChunkStore) Has(hash string) bool {
	hash = strings.ToLower(strings.TrimSpace(hash))
	if !ValidChunkHash(hash) || s.dir == "" {
		return false
	}
	_, err := os.Stat(filepath.Join(s.dir, hash+".chunk"))
	return err == nil
}

// Assemble concatenates chunks in the order given by hashes.
// MaxAssembleTotalBytes caps the concatenated size of an assembled artifact
// so repeated or oversized chunk lists cannot inflate memory unboundedly
// (SALP-I11).
const MaxAssembleTotalBytes = 64 << 20

func (s *ChunkStore) Assemble(hashes []string) ([]byte, error) {
	if len(hashes) == 0 {
		return nil, errors.New("updater: no chunks to assemble")
	}
	var out []byte
	for _, h := range hashes {
		chunk, err := s.Get(h)
		if err != nil {
			return nil, err
		}
		if len(out)+len(chunk) > MaxAssembleTotalBytes {
			return nil, fmt.Errorf("updater: assembled total exceeds %d bytes", MaxAssembleTotalBytes)
		}
		out = append(out, chunk...)
	}
	return out, nil
}

// SplitArtifact splits an artifact into fixed-size chunks and returns their
// hashes in order.
func SplitArtifact(artifact []byte, chunkSize int) []string {
	if chunkSize <= 0 {
		chunkSize = 1 << 20
	}
	var hashes []string
	for off := 0; off < len(artifact); off += chunkSize {
		end := off + chunkSize
		if end > len(artifact) {
			end = len(artifact)
		}
		sum := sha256.Sum256(artifact[off:end])
		hashes = append(hashes, hex.EncodeToString(sum[:]))
	}
	if len(hashes) == 0 {
		sum := sha256.Sum256(nil)
		hashes = append(hashes, hex.EncodeToString(sum[:]))
	}
	return hashes
}
