package drive

import (
	"bytes"
	"testing"
)

func TestDriveChunkSplitReassembleAndReplicaPlan(t *testing.T) {
	data := bytes.Repeat([]byte("salp-drive-data"), 5000)
	chunks := Split(data, 4096)
	if len(chunks) < 2 {
		t.Fatalf("expected multiple chunks, got %d", len(chunks))
	}
	for i, c := range chunks {
		if c.Index != i {
			t.Fatalf("chunk index %d", c.Index)
		}
	}
	got, err := Reassemble(chunks)
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("reassemble: err=%v equal=%v", err, bytes.Equal(got, data))
	}
	// Tampered chunk must fail hash verification.
	bad := append([]Chunk(nil), chunks...)
	bad[0].Data = append([]byte(nil), bad[0].Data...)
	bad[0].Data[0] ^= 0xff
	if _, err := Reassemble(bad); err == nil {
		t.Fatal("tampered chunk accepted")
	}
	// Duplicate replica selection must be deterministic.
	relays := []string{"relay-a", "relay-b", "relay-c", "relay-d"}
	plan1 := ReplicaPlan(chunks, relays, 2)
	plan2 := ReplicaPlan(chunks, relays, 2)
	for _, c := range chunks {
		a, b := plan1[c.SHA256], plan2[c.SHA256]
		if len(a) != 2 || len(b) != 2 || a[0] != b[0] || a[1] != b[1] {
			t.Fatalf("replica plan not deterministic for %s: %v vs %v", c.SHA256, a, b)
		}
	}
}
