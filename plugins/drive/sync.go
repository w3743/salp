package drive

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strings"
)

// FetchFileFromPeer downloads any missing chunks listed in rec over conn,
// verifies each chunk SHA-256 and the reassembled whole-file SHA-256, persists
// chunks and the manifest locally (with LocalSaved=true), and returns the
// saved record, assembled payload, and number of chunks fetched over the wire.
func (s *Service) FetchFileFromPeer(conn net.Conn, rec FileRecord) (FileRecord, []byte, int, error) {
	fileID := strings.ToLower(strings.TrimSpace(rec.FileID))
	wantSHA := strings.ToLower(strings.TrimSpace(rec.SHA256))
	if !isHexSHA256(fileID) || !isHexSHA256(wantSHA) || fileID != wantSHA {
		return FileRecord{}, nil, 0, errors.New("drive: invalid file_id or sha256")
	}
	if len(rec.ChunkHashes) == 0 {
		return FileRecord{}, nil, 0, errors.New("drive: empty chunk list")
	}
	normalizedHashes := make([]string, len(rec.ChunkHashes))
	for i, raw := range rec.ChunkHashes {
		h := strings.ToLower(strings.TrimSpace(raw))
		if !isHexSHA256(h) {
			return FileRecord{}, nil, 0, fmt.Errorf("drive: invalid chunk hash %q", raw)
		}
		normalizedHashes[i] = h
	}

	chunks := make([]Chunk, 0, len(normalizedHashes))
	var off int64
	fetched := 0
	for i, h := range normalizedHashes {
		s.mu.RLock()
		data, ok, err := s.loadChunkLocked(h)
		s.mu.RUnlock()
		if err != nil {
			return FileRecord{}, nil, fetched, err
		}
		if !ok {
			if conn == nil {
				return FileRecord{}, nil, fetched, fmt.Errorf("drive: missing chunk %s and no peer connection", h)
			}
			resp, err := CallStream(conn, "get_chunk", h, nil)
			if err != nil {
				return FileRecord{}, nil, fetched, fmt.Errorf("drive: fetch chunk %s: %w", h, err)
			}
			if resp["ok"] != true {
				return FileRecord{}, nil, fetched, fmt.Errorf("drive: peer rejected chunk %s: %v", h, resp["error"])
			}
			b64Data, _ := resp["data_b64"].(string)
			decoded, err := base64.StdEncoding.DecodeString(b64Data)
			if err != nil {
				return FileRecord{}, nil, fetched, fmt.Errorf("drive: invalid chunk %s base64: %w", h, err)
			}
			sum := sha256.Sum256(decoded)
			if hex.EncodeToString(sum[:]) != h {
				return FileRecord{}, nil, fetched, fmt.Errorf("drive: fetched chunk hash mismatch for %s", h)
			}
			data = decoded
			fetched++
		}
		chunks = append(chunks, Chunk{
			Index:  i,
			Offset: off,
			Size:   len(data),
			SHA256: h,
			Data:   data,
		})
		off += int64(len(data))
	}

	out, err := Reassemble(chunks)
	if err != nil {
		return FileRecord{}, nil, fetched, err
	}
	totalSum := sha256.Sum256(out)
	if hex.EncodeToString(totalSum[:]) != wantSHA {
		return FileRecord{}, nil, fetched, fmt.Errorf("drive: whole-file hash mismatch: got %x want %s", totalSum, wantSHA)
	}

	// Persist fetched chunks and manifest only after whole-file verification passes.
	rec.FileID = fileID
	rec.SHA256 = wantSHA
	rec.Name = SanitizeFilename(rec.Name)
	rec.Size = int64(len(out))
	rec.ChunkHashes = normalizedHashes
	rec.LocalSaved = true

	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkQuotaLocked(fileID, int64(len(out))); err != nil {
		return FileRecord{}, nil, fetched, err
	}
	for _, c := range chunks {
		cp := make([]byte, len(c.Data))
		copy(cp, c.Data)
		if err := s.persistChunkLocked(c.SHA256, cp); err != nil {
			return FileRecord{}, nil, fetched, err
		}
		if _, existed := s.chunks[c.SHA256]; !existed {
			s.chunkOrder = append(s.chunkOrder, c.SHA256)
		}
		s.chunks[c.SHA256] = cp
	}
	s.enforceChunkCapLocked()
	prev, existed := s.files[fileID]
	s.files[fileID] = rec
	if err := s.persistManifestLocked(); err != nil {
		if existed {
			s.files[fileID] = prev
		} else {
			delete(s.files, fileID)
		}
		return FileRecord{}, nil, fetched, err
	}
	return rec, out, fetched, nil
}
