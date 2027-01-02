package drive

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
)

const (
	// fetchChunkAttempts bounds per-chunk retries against a single peer.
	fetchChunkAttempts = 3
	// replicationAttempts bounds put_chunk retries against a single peer.
	replicationAttempts = 3
)

// FetchFileFromPeer downloads any missing chunks listed in rec over conn,
// verifies each chunk SHA-256 and the reassembled whole-file SHA-256, persists
// chunks and the manifest locally (with LocalSaved=true), and returns the
// saved record, assembled payload, and number of chunks fetched over the wire.
// The request is scoped to rec's group; the peer must be a member of it.
func (s *Service) FetchFileFromPeer(conn net.Conn, rec FileRecord) (FileRecord, []byte, int, error) {
	return s.fetchFileFromConn(context.Background(), conn, rec)
}

// FetchFile returns fileID's content from the local store, pulling missing
// chunks from online same-group peers when needed. Peers are tried in order;
// a peer that returns a corrupt chunk or drops mid-transfer is abandoned in
// favor of the next one, and nothing is persisted until the reassembled file
// matches its whole-file SHA-256.
func (s *Service) FetchFile(ctx context.Context, fileID string) (FileRecord, []byte, error) {
	fileID = strings.ToLower(strings.TrimSpace(fileID))
	rec0, err := s.soleLiveRecord(fileID)
	if err != nil {
		return FileRecord{}, nil, err
	}
	return s.fetchFileRecord(ctx, rec0)
}

// FetchFileInGroup pulls missing chunks of groupID's record for fileID from
// online members of that same group. Another group's directory entry with the
// same content hash is never consulted or modified.
func (s *Service) FetchFileInGroup(ctx context.Context, groupID, fileID string) (FileRecord, []byte, error) {
	fileID = strings.ToLower(strings.TrimSpace(fileID))
	rec0, ok := s.getRecordInGroup(groupID, fileID)
	if !ok || rec0.Deleted {
		return FileRecord{}, nil, fmt.Errorf("drive: unknown file %q", fileID)
	}
	return s.fetchFileRecord(ctx, rec0)
}

func (s *Service) fetchFileRecord(ctx context.Context, rec0 FileRecord) (FileRecord, []byte, error) {
	groupID := rec0.EffectiveGroup()
	fileID := rec0.FileID
	if rec, data, err := s.ReadFileInGroup(groupID, fileID); err == nil {
		if !rec.LocalSaved {
			rec = s.markLocalSavedInGroup(groupID, fileID)
		}
		return rec, data, nil
	}
	s.mu.RLock()
	peerStream := s.peerStream
	s.mu.RUnlock()
	if peerStream == nil {
		return FileRecord{}, nil, errors.New("drive: no peer connection configured")
	}
	conns, done, err := peerStream(ctx, groupID)
	if err != nil {
		return FileRecord{}, nil, err
	}
	defer done()
	var lastErr error
	for _, conn := range conns {
		if ctx.Err() != nil {
			lastErr = ctx.Err()
			break
		}
		rec, data, _, ferr := s.fetchFileFromConn(ctx, conn, rec0)
		if ferr == nil {
			return rec, data, nil
		}
		lastErr = ferr
	}
	if lastErr == nil {
		lastErr = errors.New("drive: no online group peer")
	}
	return FileRecord{}, nil, lastErr
}

// markLocalSaved flips LocalSaved on a record whose content was just
// reassembled and verified from chunks this node holds (for example chunks
// pushed by a replica target before the file table arrived). It is a local
// state change only and does not bump the file's version.
func (s *Service) markLocalSavedInGroup(groupID, fileID string) FileRecord {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := recordKey(groupID, fileID)
	rec, ok := s.files[key]
	if !ok {
		return FileRecord{}
	}
	if !rec.Deleted && !rec.LocalSaved {
		rec.LocalSaved = true
		s.files[key] = rec
		_ = s.persistManifestLocked()
	}
	return cloneRecord(rec)
}

func (s *Service) fetchFileFromConn(ctx context.Context, conn net.Conn, rec FileRecord) (FileRecord, []byte, int, error) {
	fileID := strings.ToLower(strings.TrimSpace(rec.FileID))
	wantSHA := strings.ToLower(strings.TrimSpace(rec.SHA256))
	if !isHexSHA256(fileID) || !isHexSHA256(wantSHA) || fileID != wantSHA {
		return FileRecord{}, nil, 0, errors.New("drive: invalid file_id or sha256")
	}
	if len(rec.ChunkHashes) == 0 {
		return FileRecord{}, nil, 0, errors.New("drive: empty chunk list")
	}
	groupID := rec.EffectiveGroup()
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
		if err := ctx.Err(); err != nil {
			return FileRecord{}, nil, fetched, err
		}
		s.mu.RLock()
		data, ok, err := s.loadChunkLocked(h)
		s.mu.RUnlock()
		if err != nil {
			// A corrupt local chunk behaves like a missing one: refetch it.
			ok = false
		}
		if !ok {
			if conn == nil {
				return FileRecord{}, nil, fetched, fmt.Errorf("drive: missing chunk %s and no peer connection", h)
			}
			decoded, ferr := fetchChunkFromConn(ctx, conn, groupID, h)
			if ferr != nil {
				return FileRecord{}, nil, fetched, ferr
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
	rec.GroupID = groupID
	rec.Name = SanitizeFilename(rec.Name)
	rec.Size = int64(len(out))
	rec.ChunkHashes = normalizedHashes
	rec.Deleted = false
	rec.DeletedAt = 0
	rec.LocalSaved = true

	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkQuotaLocked(groupID, fileID, int64(len(out))); err != nil {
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
		s.grantChunkGroupLocked(groupID, c.SHA256)
	}
	s.enforceChunkCapLocked()
	key := recordKey(groupID, fileID)
	prev, existed := s.files[key]
	if existed && !prev.Deleted {
		// Keep local-only state: created time, version and confirmed replicas
		// belong to this node's manifest, not to the fetched summary.
		rec.CreatedAt = prev.CreatedAt
		rec.ConfirmedPeers = append([]string(nil), prev.ConfirmedPeers...)
		if prev.UpdatedAt > 0 {
			rec.UpdatedAt = prev.UpdatedAt
		}
		if prev.Name != "" {
			rec.Name = prev.Name
		}
		rec.GroupID = prev.EffectiveGroup()
	} else if existed && prev.Deleted && prev.UpdatedAt > rec.UpdatedAt {
		// A tombstone newer than the record we tried to fetch wins: the file
		// was deleted locally after the download started.
		return FileRecord{}, nil, fetched, fmt.Errorf("drive: file %s was deleted", fileID)
	}
	if rec.UpdatedAt == 0 {
		rec.UpdatedAt = time.Now().UnixMilli()
	}
	s.files[key] = rec
	if err := s.persistManifestLocked(); err != nil {
		if existed {
			s.files[key] = prev
		} else {
			delete(s.files, key)
		}
		return FileRecord{}, nil, fetched, err
	}
	return cloneRecord(rec), out, fetched, nil
}

// fetchChunkFromConn requests hash from conn within groupID, retrying
// transient failures and rejecting any payload whose SHA-256 does not match.
func fetchChunkFromConn(ctx context.Context, conn net.Conn, groupID, hash string) ([]byte, error) {
	var lastErr error
	for attempt := 0; attempt < fetchChunkAttempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		resp, err := CallStreamGroup(conn, "get_chunk", groupID, hash, nil)
		if err != nil {
			lastErr = fmt.Errorf("drive: fetch chunk %s: %w", hash, err)
		} else if resp["ok"] != true {
			lastErr = fmt.Errorf("drive: peer rejected chunk %s: %v", hash, resp["error"])
			if msg, _ := resp["error"].(string); strings.Contains(msg, "unauthorized") {
				return nil, lastErr
			}
		} else {
			b64Data, _ := resp["data_b64"].(string)
			decoded, derr := base64.StdEncoding.DecodeString(b64Data)
			if derr != nil {
				lastErr = fmt.Errorf("drive: invalid chunk %s base64: %w", hash, derr)
			} else {
				sum := sha256.Sum256(decoded)
				if hex.EncodeToString(sum[:]) == hash {
					return decoded, nil
				}
				lastErr = fmt.Errorf("drive: fetched chunk hash mismatch for %s", hash)
			}
		}
		if attempt+1 < fetchChunkAttempts {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(time.Duration(attempt+1) * 25 * time.Millisecond):
			}
		}
	}
	return nil, lastErr
}
