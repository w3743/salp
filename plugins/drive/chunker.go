package drive

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"

	"github.com/w3743/salp/pkg/mailbox"
)

// DefaultChunkSize is the default file-transfer chunk size (1 MiB).
const DefaultChunkSize = 1 << 20

// Chunk is one content-addressed file chunk.
type Chunk struct {
	Index  int
	Offset int64
	Size   int
	SHA256 string
	Data   []byte
}

// Split divides data into content-addressed chunks.
func Split(data []byte, chunkSize int) []Chunk {
	if chunkSize <= 0 {
		chunkSize = DefaultChunkSize
	}
	var out []Chunk
	for off := 0; off < len(data); off += chunkSize {
		end := off + chunkSize
		if end > len(data) {
			end = len(data)
		}
		part := data[off:end]
		sum := sha256.Sum256(part)
		out = append(out, Chunk{
			Index: len(out), Offset: int64(off), Size: len(part),
			SHA256: hex.EncodeToString(sum[:]), Data: part,
		})
	}
	return out
}

// Reassemble verifies chunk hashes, ordering and sizes and concatenates them.
func Reassemble(chunks []Chunk) ([]byte, error) {
	if len(chunks) == 0 {
		return nil, errors.New("drive: no chunks to reassemble")
	}
	sorted := append([]Chunk(nil), chunks...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Index < sorted[j].Index })
	var out []byte
	for i, c := range sorted {
		if c.Index != i {
			return nil, fmt.Errorf("drive: chunk index gap at %d", i)
		}
		if c.Offset != int64(len(out)) {
			return nil, fmt.Errorf("drive: chunk offset mismatch at %d", i)
		}
		if c.Size != len(c.Data) {
			return nil, fmt.Errorf("drive: chunk size mismatch at %d", i)
		}
		sum := sha256.Sum256(c.Data)
		if hex.EncodeToString(sum[:]) != c.SHA256 {
			return nil, fmt.Errorf("drive: chunk %d hash mismatch", i)
		}
		out = append(out, c.Data...)
	}
	return out, nil
}

// SelectReplicas returns deterministic relay peers for a chunk hash using
// rendezvous hashing, so every node agrees on the replica set.
func SelectReplicas(chunkHash string, relays []string, count int) []string {
	return mailbox.SelectReplicas(chunkHash, relays, count)
}

// ReplicaPlan maps each chunk hash to its selected relay replicas.
func ReplicaPlan(chunks []Chunk, relays []string, replicasPerChunk int) map[string][]string {
	plan := make(map[string][]string, len(chunks))
	for _, c := range chunks {
		plan[c.SHA256] = SelectReplicas(c.SHA256, relays, replicasPerChunk)
	}
	return plan
}
