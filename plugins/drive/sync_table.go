package drive

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
)

// MergeStats summarizes what one file-table merge changed locally.
type MergeStats struct {
	Added   int `json:"added"`
	Updated int `json:"updated"`
	Deleted int `json:"deleted"`
}

// Add accumulates another merge result into m.
func (m *MergeStats) Add(o MergeStats) {
	m.Added += o.Added
	m.Updated += o.Updated
	m.Deleted += o.Deleted
}

// recordVersionMs is the last-writer-wins timestamp of a record. Legacy
// records without UpdatedAt fall back to CreatedAt (seconds) so old manifests
// still order correctly against millisecond-stamped updates.
func recordVersionMs(rec FileRecord) int64 {
	if rec.UpdatedAt > 0 {
		return rec.UpdatedAt
	}
	if rec.CreatedAt > 0 {
		return rec.CreatedAt * 1000
	}
	return 1
}

// validPeerRecord validates a record received from another node's file table.
// It only accepts records that belong to the requested group, are addressed by
// a well-formed SHA-256 file id, and reference well-formed chunk hashes.
func validPeerRecord(rec FileRecord, wantGroup string) (FileRecord, bool) {
	id := strings.ToLower(strings.TrimSpace(rec.FileID))
	if !isHexSHA256(id) {
		return rec, false
	}
	rec.FileID = id
	if rec.EffectiveGroup() != wantGroup {
		return rec, false
	}
	rec.GroupID = wantGroup
	rec.SHA256 = strings.ToLower(strings.TrimSpace(rec.SHA256))
	if rec.SHA256 != id {
		return rec, false
	}
	rec.ConfirmedPeers = nil
	rec.Replicas = nil
	rec.LocalSaved = false
	if rec.Deleted {
		rec.ChunkHashes = nil
		return rec, true
	}
	if len(rec.ChunkHashes) == 0 || rec.Size < 0 {
		return rec, false
	}
	hashes := make([]string, len(rec.ChunkHashes))
	for i, raw := range rec.ChunkHashes {
		h := strings.ToLower(strings.TrimSpace(raw))
		if !isHexSHA256(h) {
			return rec, false
		}
		hashes[i] = h
	}
	rec.ChunkHashes = hashes
	rec.Name = SanitizeFilename(rec.Name)
	return rec, true
}

// localChunksPresentLocked reports whether every hash is loadable (and hash
// verified) locally. Callers must hold s.mu.
func (s *Service) localChunksPresentLocked(hashes []string) bool {
	if len(hashes) == 0 {
		return false
	}
	for _, h := range hashes {
		if _, ok, err := s.loadChunkLocked(h); err != nil || !ok {
			return false
		}
	}
	return true
}

// mergePeerRecordsLocked applies LWW (UpdatedAt, then tombstone-wins-on-tie)
// over the peer's records. Local-only fields (LocalSaved, ConfirmedPeers) are
// never overwritten by peer claims. Callers must hold s.mu for writing.
func (s *Service) mergePeerRecordsLocked(records []FileRecord, groupID string) (MergeStats, bool) {
	st, changed, _ := s.mergePeerRecordsWithOrphansLocked(records, groupID)
	return st, changed
}

// mergePeerRecordsWithOrphansLocked is mergePeerRecordsLocked plus the list of
// chunk hashes orphaned by applied tombstones. The caller persists the merged
// state first and only then removes those chunk files from disk.
func (s *Service) mergePeerRecordsWithOrphansLocked(records []FileRecord, groupID string) (MergeStats, bool, []string) {
	var st MergeStats
	var orphans []string
	changed := false
	for _, raw := range records {
		inc, ok := validPeerRecord(raw, groupID)
		if !ok {
			continue
		}
		key := recordKey(groupID, inc.FileID)
		cur, exists := s.files[key]
		if !exists {
			s.files[key] = inc
			changed = true
			if inc.Deleted {
				// A tombstone for a file we never had suppresses future
				// resurrection but is not a visible deletion.
				continue
			}
			st.Added++
			continue
		}
		curV := recordVersionMs(cur)
		incV := recordVersionMs(inc)
		apply := incV > curV || (incV == curV && inc.Deleted && !cur.Deleted)
		if !apply {
			continue
		}
		if inc.Deleted {
			if cur.Deleted {
				continue
			}
			s.files[key] = inc
			orphans = append(orphans, s.releaseChunksOnDeleteLocked(cur)...)
			st.Deleted++
			changed = true
			continue
		}
		merged := inc
		if cur.CreatedAt != 0 {
			merged.CreatedAt = cur.CreatedAt
		}
		merged.ConfirmedPeers = append([]string(nil), cur.ConfirmedPeers...)
		merged.LocalSaved = s.localChunksPresentLocked(merged.ChunkHashes)
		if cur.Deleted {
			st.Added++
		} else {
			st.Updated++
		}
		s.files[key] = merged
		for _, h := range merged.ChunkHashes {
			s.grantChunkGroupLocked(groupID, h)
		}
		changed = true
	}
	return st, changed, orphans
}

// SyncFileTableStats pulls the peer's group file table over conn and merges it
// into the local index using last-writer-wins semantics with deletion
// tombstones. Records that are new to this node are stored known-but-unsaved
// (LocalSaved=false); content is fetched only on demand. Peers' timestamps
// decide conflicts, so a stale peer can no longer pin old metadata forever.
func (s *Service) SyncFileTableStats(conn net.Conn, groupID string) (MergeStats, error) {
	var st MergeStats
	groupID = strings.TrimSpace(groupID)
	if groupID == "" {
		return st, errors.New("drive: group_id required")
	}
	groupID = normalizeGroupID(groupID)
	resp, err := CallStreamGroup(conn, "list", groupID, "", nil)
	if err != nil {
		return st, err
	}
	if resp["ok"] != true {
		return st, fmt.Errorf("drive: peer rejected list: %v", resp["error"])
	}
	raw, err := json.Marshal(resp["files"])
	if err != nil {
		return st, err
	}
	var peerRecords []FileRecord
	if err := json.Unmarshal(raw, &peerRecords); err != nil {
		return st, err
	}
	s.mu.Lock()
	filesSnap := make(map[fileKey]FileRecord, len(s.files))
	for k, v := range s.files {
		filesSnap[k] = v
	}
	chunkSnap := s.snapshotChunkStateLocked()
	st, changed, orphans := s.mergePeerRecordsWithOrphansLocked(peerRecords, groupID)
	var perr error
	if changed {
		perr = s.persistManifestLocked()
		if perr != nil {
			// The manifest on disk still describes the pre-merge state. Roll
			// back the in-memory index and grants so a failed sync cannot
			// hide records or drop chunk access until the next restart.
			s.files = filesSnap
			s.restoreChunkStateLocked(chunkSnap)
			st = MergeStats{}
		} else {
			s.removeOrphanChunkFilesLocked(orphans)
		}
	}
	s.mu.Unlock()
	return st, perr
}

// SyncFileTable pulls the peer's group file table over conn and returns the
// number of newly discovered records (kept for callers that only track adds).
func (s *Service) SyncFileTable(conn net.Conn, groupID string) (int, error) {
	st, err := s.SyncFileTableStats(conn, groupID)
	return st.Added, err
}
