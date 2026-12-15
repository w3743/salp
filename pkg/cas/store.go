// Package cas implements content-addressed block storage and multi-terminal
// concurrent IPv6 swarm fetching (with optional HTTP/HTTPS WebSeed repair) so
// large updates, community plugin packages, cloud files, and website assets
// are offloaded onto EdgeRelay terminals rather than CoreSeed servers.
package cas

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// DefaultBlockSize is the default 256 KiB CAS block size optimized for parallel
// home-broadband IPv6 terminal swarming (30-50 Mbps residential uplinks).
const DefaultBlockSize = 256 * 1024

// MaxBlockSize bounds any single content-addressed block to 4 MiB.
const MaxBlockSize = 4 * 1024 * 1024

// ErrBlockNotFound indicates a block is absent locally and across queried peers.
var ErrBlockNotFound = errors.New("cas: block not found")

// ErrIntegrityMismatch indicates a block or assembled root failed SHA-256 verification.
var ErrIntegrityMismatch = errors.New("cas: block integrity mismatch")

// Store persists and verifies content-addressed SHA-256 blocks on disk or in memory.
type Store struct {
	mu        sync.RWMutex
	dir       string
	blockSize int
	mem       map[string][]byte
}

// OpenStore opens a disk-backed CAS store (or in-memory store when dir is empty).
func OpenStore(dir string, blockSize int) (*Store, error) {
	if blockSize <= 0 {
		blockSize = DefaultBlockSize
	}
	if blockSize > MaxBlockSize {
		return nil, fmt.Errorf("cas: block size %d exceeds max %d", blockSize, MaxBlockSize)
	}
	if dir != "" {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, err
		}
	}
	s := &Store{dir: dir, blockSize: blockSize}
	if dir == "" {
		s.mem = make(map[string][]byte)
	}
	return s, nil
}

// ValidHash checks whether h is a 64-character hex SHA-256 digest.
func ValidHash(h string) bool {
	if len(h) != 64 {
		return false
	}
	for _, r := range strings.ToLower(h) {
		if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f')) {
			return false
		}
	}
	return true
}

// PutBlock stores a single block and returns its lowercase hex SHA-256 digest.
func (s *Store) PutBlock(data []byte) (string, error) {
	if len(data) > MaxBlockSize {
		return "", fmt.Errorf("cas: block size %d exceeds max %d", len(data), MaxBlockSize)
	}
	sum := sha256.Sum256(data)
	hash := hex.EncodeToString(sum[:])

	if s.dir == "" {
		s.mu.Lock()
		s.mem[hash] = append([]byte(nil), data...)
		s.mu.Unlock()
		return hash, nil
	}

	path := filepath.Join(s.dir, hash+".blk")
	if _, err := os.Stat(path); err == nil {
		return hash, nil
	}
	tmp, err := os.CreateTemp(s.dir, ".blk-*")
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

// GetBlock reads and verifies a block by its SHA-256 digest.
func (s *Store) GetBlock(hash string) ([]byte, error) {
	hash = strings.ToLower(strings.TrimSpace(hash))
	if !ValidHash(hash) {
		return nil, errors.New("cas: invalid block hash")
	}
	if s.dir == "" {
		s.mu.RLock()
		raw, ok := s.mem[hash]
		s.mu.RUnlock()
		if !ok {
			return nil, ErrBlockNotFound
		}
		return append([]byte(nil), raw...), nil
	}
	raw, err := os.ReadFile(filepath.Join(s.dir, hash+".blk"))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, ErrBlockNotFound
		}
		return nil, err
	}
	if len(raw) > MaxBlockSize {
		return nil, fmt.Errorf("%w: stored block exceeds max size", ErrIntegrityMismatch)
	}
	sum := sha256.Sum256(raw)
	if hex.EncodeToString(sum[:]) != hash {
		return nil, fmt.Errorf("%w: block %s corrupted on disk", ErrIntegrityMismatch, hash)
	}
	return raw, nil
}

// HasBlock reports whether hash is already cached locally.
func (s *Store) HasBlock(hash string) bool {
	hash = strings.ToLower(strings.TrimSpace(hash))
	if !ValidHash(hash) {
		return false
	}
	if s.dir == "" {
		s.mu.RLock()
		_, ok := s.mem[hash]
		s.mu.RUnlock()
		return ok
	}
	_, err := os.Stat(filepath.Join(s.dir, hash+".blk"))
	return err == nil
}

// SplitAndStore splits r into fixed-size blocks, stores each block in s, and
// returns both the whole-payload SHA-256 rootHash and the ordered chunkHashes.
func (s *Store) SplitAndStore(r io.Reader) (rootHash string, chunkHashes []string, err error) {
	whole := sha256.New()
	buf := make([]byte, s.blockSize)
	for {
		n, rErr := io.ReadFull(r, buf)
		if n > 0 {
			chunk := buf[:n]
			whole.Write(chunk)
			h, pErr := s.PutBlock(chunk)
			if pErr != nil {
				return "", nil, pErr
			}
			chunkHashes = append(chunkHashes, h)
		}
		if errors.Is(rErr, io.EOF) || errors.Is(rErr, io.ErrUnexpectedEOF) {
			break
		}
		if rErr != nil {
			return "", nil, rErr
		}
	}
	if len(chunkHashes) == 0 {
		h, pErr := s.PutBlock(nil)
		if pErr != nil {
			return "", nil, pErr
		}
		chunkHashes = []string{h}
	}
	return hex.EncodeToString(whole.Sum(nil)), chunkHashes, nil
}
