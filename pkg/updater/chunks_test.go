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
