package updater

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"testing"
)

func TestChunkStoreRoundTripAndIntegrity(t *testing.T) {
	store, err := OpenChunkStore(t.TempDir(), 64)
	if err != nil {
		t.Fatal(err)
	}
	a := []byte("first-chunk")
	b := []byte("second-chunk")
	ha, err := store.Put(a)
	if err != nil {
		t.Fatal(err)
	}
	hb, err := store.Put(b)
	if err != nil {
		t.Fatal(err)
	}
	if !store.Has(ha) || !store.Has(hb) {
		t.Fatal("chunks missing after put")
	}
	got, err := store.Assemble([]string{ha, hb})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, append(append([]byte{}, a...), b...)) {
		t.Fatalf("assembled = %q", got)
	}
	if _, err := store.Get("not-a-hash"); err == nil {
		t.Fatal("invalid hash accepted")
	}
	missing := sha256.Sum256([]byte("absent"))
	if _, err := store.Get(hex.EncodeToString(missing[:])); !errors.Is(err, ErrChunkNotFound) {
		t.Fatalf("expected not found, got %v", err)
	}
	if _, err := store.Put(bytes.Repeat([]byte("x"), 65)); err == nil {
		t.Fatal("oversized chunk accepted")
	}
}

func TestSplitArtifactMatchesChunkHashes(t *testing.T) {
	artifact := bytes.Repeat([]byte("salp"), 10000)
	hashes := SplitArtifact(artifact, 4096)
	store, _ := OpenChunkStore(t.TempDir(), 1<<20)
	for i := 0; i*4096 < len(artifact); i++ {
		end := (i + 1) * 4096
		if end > len(artifact) {
			end = len(artifact)
		}
		h, err := store.Put(artifact[i*4096 : end])
		if err != nil {
			t.Fatal(err)
		}
		if h != hashes[i] {
			t.Fatalf("chunk %d hash mismatch", i)
		}
	}
	assembled, err := store.Assemble(hashes)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(assembled, artifact) {
		t.Fatal("assembled artifact mismatch")
	}
}

func TestAssembleTotalCap(t *testing.T) {
	cs, err := OpenChunkStore(t.TempDir(), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	// Fill well past the assemble cap with repeated chunk references: the
	// cap counts concatenated bytes, so duplicates inflate too.
	chunk := make([]byte, 1<<20)
	for i := range chunk {
		chunk[i] = byte(i)
	}
	h, err := cs.Put(chunk)
	if err != nil {
		t.Fatal(err)
	}
	hashes := make([]string, 0, MaxAssembleTotalBytes/(1<<20)+1)
	for len(hashes) <= MaxAssembleTotalBytes/(1<<20) {
		hashes = append(hashes, h)
	}
	if _, err := cs.Assemble(hashes); err == nil {
		t.Fatal("oversized assembly accepted")
	}
	exact := hashes[:MaxAssembleTotalBytes/(1<<20)]
	if _, err := cs.Assemble(exact); err != nil {
		t.Fatalf("exact-cap assembly: %v", err)
	}
}

func TestChunkStoreCount(t *testing.T) {
	store, err := OpenChunkStore(t.TempDir(), 0)
	if err != nil {
		t.Fatal(err)
	}
	if store.Count() != 0 {
		t.Fatalf("empty store counted %d chunks", store.Count())
	}
	if _, err := store.Put([]byte("first-chunk")); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Put([]byte("second-chunk")); err != nil {
		t.Fatal(err)
	}
	// Re-putting an identical chunk is idempotent and must not double-count.
	if _, err := store.Put([]byte("first-chunk")); err != nil {
		t.Fatal(err)
	}
	if store.Count() != 2 {
		t.Fatalf("Count() = %d, want 2", store.Count())
	}
}
