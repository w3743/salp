package cas

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestCASStoreIntegrityAndBoundaries(t *testing.T) {
	// Reject oversized block size at open time.
	if _, err := OpenStore(t.TempDir(), MaxBlockSize+1); err == nil {
		t.Fatal("expected OpenStore to reject blockSize > MaxBlockSize")
	}

	dir := t.TempDir()
	s, err := OpenStore(dir, 1024)
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}

	// Reject oversized block on PutBlock.
	if _, err := s.PutBlock(make([]byte, MaxBlockSize+1)); err == nil {
		t.Fatal("expected PutBlock to reject oversized block")
	}

	// Reject path-traversal and invalid hashes.
	for _, bad := range []string{"", "../secret", stringsRepeat("a", 63), stringsRepeat("g", 64)} {
		if s.HasBlock(bad) {
			t.Fatalf("HasBlock(%q) must be false", bad)
		}
		if _, err := s.GetBlock(bad); err == nil {
			t.Fatalf("GetBlock(%q) must fail", bad)
		}
	}

	// Empty input produces a single verified empty-block SHA-256 digest.
	emptySum := sha256.Sum256(nil)
	emptyHash := hex.EncodeToString(emptySum[:])
	root, chunks, err := s.SplitAndStore(bytes.NewReader(nil))
	if err != nil || root != emptyHash || len(chunks) != 1 || chunks[0] != emptyHash {
		t.Fatalf("unexpected empty SplitAndStore: root=%s chunks=%v err=%v", root, chunks, err)
	}

	// Corrupted block on disk returns ErrIntegrityMismatch.
	h, err := s.PutBlock([]byte("good-block-data"))
	if err != nil {
		t.Fatal(err)
	}
	blkPath := filepath.Join(dir, h+".blk")
	if err := os.WriteFile(blkPath, []byte("tampered"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetBlock(h); !errors.Is(err, ErrIntegrityMismatch) {
		t.Fatalf("expected ErrIntegrityMismatch for corrupted disk block, got %v", err)
	}
}

func stringsRepeat(ch string, n int) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = ch[0]
	}
	return string(b)
}
