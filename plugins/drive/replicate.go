package drive

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
)

// pushChunkWithRetry sends one chunk to conn (scoped to groupID) and requires
// the receiver to echo the hash it verified. Transient failures are retried a
// bounded number of times.
func pushChunkWithRetry(ctx context.Context, conn net.Conn, groupID, hash string, data []byte) error {
	var lastErr error
	for attempt := 0; attempt < replicationAttempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		resp, err := CallStreamGroup(conn, "put_chunk", groupID, hash, data)
		if err == nil && resp["ok"] == true && strings.EqualFold(wireString(resp["hash"]), hash) {
			return nil
		}
		if err != nil {
			lastErr = fmt.Errorf("drive: push chunk %s: %w", hash, err)
		} else {
			lastErr = fmt.Errorf("drive: peer rejected chunk %s: %v", hash, resp["error"])
		}
		if attempt+1 < replicationAttempts {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(time.Duration(attempt+1) * 30 * time.Millisecond):
			}
		}
	}
	return lastErr
}

func wireString(v any) string {
	s, _ := v.(string)
	return s
}

func wireLowerStrings(v any) []string {
	arr, ok := v.([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(arr))
	for _, it := range arr {
		if s, ok := it.(string); ok {
			out = append(out, strings.ToLower(s))
		}
	}
	return out
}

func containsString(list []string, want string) bool {
	for _, v := range list {
		if v == want {
			return true
		}
	}
	return false
}

// peerHoldsChunks asks conn which of hashes it actually holds (verified and
// owned) within groupID.
func (s *Service) peerHoldsChunks(conn net.Conn, groupID string, hashes []string) (held, missing []string, err error) {
	resp, err := callWire(conn, driveWireRequest{Op: "has_chunks", GroupID: groupID, Hashes: hashes})
	if err != nil {
		return nil, nil, fmt.Errorf("drive: has_chunks: %w", err)
	}
	if resp["ok"] != true {
		return nil, nil, fmt.Errorf("drive: peer rejected has_chunks: %v", resp["error"])
	}
	return wireLowerStrings(resp["held"]), wireLowerStrings(resp["missing"]), nil
}

// ReplicateFile pushes every chunk of fileID to online same-group peers over
// the drive wire protocol. A peer is written into ConfirmedPeers only after it
// acknowledged every chunk and then confirmed (via has_chunks) that it holds
// and can serve all of them. Returns the peers newly confirmed in this call.
func (s *Service) ReplicateFile(ctx context.Context, fileID string, replicas int) ([]string, error) {
	fileID = strings.ToLower(strings.TrimSpace(fileID))
	rec, err := s.soleLiveRecord(fileID)
	if err != nil {
		return nil, err
	}
	return s.replicateFileRecord(ctx, rec, replicas)
}

// ReplicateFileInGroup pushes every chunk of groupID's record for fileID to
// online members of the same group. Identical content in another group is not
// used to decide candidates or confirmations.
func (s *Service) ReplicateFileInGroup(ctx context.Context, groupID, fileID string, replicas int) ([]string, error) {
	fileID = strings.ToLower(strings.TrimSpace(fileID))
	rec, ok := s.getRecordInGroup(groupID, fileID)
	if !ok || rec.Deleted {
		return nil, fmt.Errorf("drive: unknown file %q", fileID)
	}
	return s.replicateFileRecord(ctx, rec, replicas)
}

func (s *Service) replicateFileRecord(ctx context.Context, rec FileRecord, replicas int) ([]string, error) {
	fileID := rec.FileID
	groupID := rec.EffectiveGroup()
	if len(rec.ChunkHashes) == 0 {
		return nil, errors.New("drive: file has no chunks")
	}
	target := replicas
	if target <= 0 {
		target = 1
	}
	s.mu.RLock()
	peerStream := s.peerStream
	chunkData := make([][]byte, 0, len(rec.ChunkHashes))
	for _, h := range rec.ChunkHashes {
		d, ok, err := s.loadChunkLocked(h)
		if err != nil || !ok {
			s.mu.RUnlock()
			return nil, fmt.Errorf("drive: local chunk %s unavailable for replication", h)
		}
		chunkData = append(chunkData, d)
	}
	s.mu.RUnlock()
	if peerStream == nil {
		return nil, errors.New("drive: no peer connection configured")
	}

	confirmed := make(map[string]bool)
	s.mu.RLock()
	if cur, ok := s.files[recordKey(groupID, fileID)]; ok {
		for _, p := range cur.ConfirmedPeers {
			confirmed[p] = true
		}
	}
	s.mu.RUnlock()
	need := func() int { return target - len(confirmed) }
	if need() <= 0 {
		return nil, nil
	}

	conns, done, err := peerStream(ctx, groupID)
	if err != nil {
		return nil, err
	}
	defer done()

	added := make([]string, 0, target)
	tried := make(map[string]bool)
	var lastErr error
	for _, conn := range conns {
		if need() <= 0 {
			break
		}
		pid := PeerIDOfConn(conn)
		if pid == "" || tried[pid] || confirmed[pid] {
			continue
		}
		tried[pid] = true
		if err := ctx.Err(); err != nil {
			lastErr = err
			break
		}
		missing := rec.ChunkHashes
		if _, gotMissing, herr := s.peerHoldsChunks(conn, groupID, rec.ChunkHashes); herr == nil {
			missing = gotMissing
			if missing == nil {
				// The peer answered has_chunks with an empty missing list:
				// it already holds everything.
				missing = []string{}
			}
		}
		pushFailed := false
		for i, h := range rec.ChunkHashes {
			if !containsString(missing, h) {
				continue
			}
			if perr := pushChunkWithRetry(ctx, conn, groupID, h, chunkData[i]); perr != nil {
				lastErr = perr
				pushFailed = true
				break
			}
		}
		if pushFailed {
			continue
		}
		_, stillMissing, verr := s.peerHoldsChunks(conn, groupID, rec.ChunkHashes)
		if verr != nil {
			lastErr = verr
			continue
		}
		if len(stillMissing) > 0 {
			lastErr = fmt.Errorf("drive: peer %s is missing %d chunks after push", pid, len(stillMissing))
			continue
		}
		if merr := s.MarkReplicaConfirmedInGroup(groupID, fileID, pid); merr != nil {
			lastErr = merr
			continue
		}
		confirmed[pid] = true
		added = append(added, pid)
	}
	if need() > 0 && len(added) == 0 {
		if lastErr == nil {
			lastErr = errors.New("drive: no online same-group replica target")
		}
		return added, lastErr
	}
	if need() > 0 && lastErr != nil {
		return added, lastErr
	}
	return added, nil
}

// VerifyReplicaPeer proves that peerID is reachable in the file's group and
// currently holds every chunk of fileID, then records it as a confirmed
// replica. Used by /api/confirm_replica; a bare peer id supplied by a caller
// is never trusted without this round trip.
func (s *Service) VerifyReplicaPeer(ctx context.Context, fileID, peerID string) error {
	fileID = strings.ToLower(strings.TrimSpace(fileID))
	peerID = strings.TrimSpace(peerID)
	if !isHexSHA256(fileID) || peerID == "" {
		return errors.New("drive: invalid file_id or peer_id")
	}
	rec, err := s.soleLiveRecord(fileID)
	if err != nil {
		return err
	}
	return s.verifyReplicaPeerRecord(ctx, rec, peerID)
}

// VerifyReplicaPeerInGroup proves that peerID is reachable in groupID and
// currently holds every chunk of its record for fileID, then records the
// confirmation on that group's record only.
func (s *Service) VerifyReplicaPeerInGroup(ctx context.Context, groupID, fileID, peerID string) error {
	fileID = strings.ToLower(strings.TrimSpace(fileID))
	peerID = strings.TrimSpace(peerID)
	if !isHexSHA256(fileID) || peerID == "" {
		return errors.New("drive: invalid file_id or peer_id")
	}
	rec, ok := s.getRecordInGroup(groupID, fileID)
	if !ok || rec.Deleted {
		return fmt.Errorf("drive: unknown file %q", fileID)
	}
	return s.verifyReplicaPeerRecord(ctx, rec, peerID)
}

func (s *Service) verifyReplicaPeerRecord(ctx context.Context, rec FileRecord, peerID string) error {
	fileID := rec.FileID
	s.mu.RLock()
	peerStream := s.peerStream
	s.mu.RUnlock()
	if peerStream == nil {
		return errors.New("drive: no peer connection configured")
	}
	groupID := rec.EffectiveGroup()
	conns, done, err := peerStream(ctx, groupID)
	if err != nil {
		return err
	}
	defer done()
	var lastErr error
	for _, conn := range conns {
		if PeerIDOfConn(conn) != peerID {
			continue
		}
		_, missing, herr := s.peerHoldsChunks(conn, groupID, rec.ChunkHashes)
		if herr != nil {
			lastErr = herr
			continue
		}
		if len(missing) > 0 {
			lastErr = fmt.Errorf("drive: peer %s holds %d of %d chunks", peerID, len(rec.ChunkHashes)-len(missing), len(rec.ChunkHashes))
			continue
		}
		return s.MarkReplicaConfirmedInGroup(groupID, fileID, peerID)
	}
	if lastErr != nil {
		return lastErr
	}
	return fmt.Errorf("drive: peer %s is not a reachable member of group %s", peerID, groupID)
}

// verifyConfirmedPeers checks each confirmed peer for reachability and full
// chunk possession. Unreachable peers are reported as stale.
func (s *Service) verifyConfirmedPeers(ctx context.Context, rec FileRecord, peers []string) (verified, stale []string) {
	if len(peers) == 0 {
		return nil, nil
	}
	s.mu.RLock()
	peerStream := s.peerStream
	s.mu.RUnlock()
	if peerStream == nil {
		return nil, append([]string(nil), peers...)
	}
	groupID := rec.EffectiveGroup()
	conns, done, err := peerStream(ctx, groupID)
	if err != nil {
		return nil, append([]string(nil), peers...)
	}
	defer done()
	byPeer := make(map[string]net.Conn, len(conns))
	for _, conn := range conns {
		if pid := PeerIDOfConn(conn); pid != "" {
			byPeer[pid] = conn
		}
	}
	for _, p := range peers {
		conn, ok := byPeer[p]
		if !ok {
			stale = append(stale, p)
			continue
		}
		_, missing, herr := s.peerHoldsChunks(conn, groupID, rec.ChunkHashes)
		if herr != nil || len(missing) > 0 {
			stale = append(stale, p)
			continue
		}
		verified = append(verified, p)
	}
	return verified, stale
}

// CheckReplicaHealthLive augments CheckReplicaHealth by actually probing each
// confirmed peer: it must be reachable in the group and able to serve every
// chunk. UnderReplicated is recomputed from the verified (not claimed) peers.
func (s *Service) CheckReplicaHealthLive(ctx context.Context, targetReplicas int) []ReplicaHealth {
	out := s.CheckReplicaHealth(targetReplicas)
	if len(out) == 0 {
		return out
	}
	s.mu.RLock()
	peerStream := s.peerStream
	s.mu.RUnlock()
	if peerStream == nil {
		return out
	}
	for i := range out {
		out[i].LiveChecked = true
		rec, ok := s.getRecordInGroup(out[i].GroupID, out[i].FileID)
		if !ok || rec.Deleted {
			continue
		}
		verified, stale := s.verifyConfirmedPeers(ctx, rec, out[i].ConfirmedPeers)
		out[i].VerifiedPeers = verified
		out[i].StalePeers = stale
		out[i].UnderReplicated = len(verified) < out[i].TargetReplicas
	}
	return out
}
