package drive

import (
	"encoding/json"
	"errors"
	"net"
)

// SyncFileTable pulls the peer's group file table over conn (#38/F8) and
// merges it into the local index: the wire "list" op returns the peer's
// records for groupID, and unseen records are stored known-but-unsaved
// (LocalSaved=false). This is a one-way merge of peer metadata under the
// list-first design — file content is fetched only on click through
// FetchFileFromPeer, local records win conflicts, and there is no background
// periodic sync and no bidirectional state replication.
func (s *Service) SyncFileTable(conn net.Conn, groupID string) (int, error) {
	resp, err := CallStreamGroup(conn, "list", groupID, "", nil)
	if err != nil {
		return 0, err
	}
	if resp["ok"] != true {
		return 0, errors.New("drive: peer rejected list: " + resp["error"].(string))
	}
	raw, err := json.Marshal(resp["files"])
	if err != nil {
		return 0, err
	}
	var peerRecords []FileRecord
	if err := json.Unmarshal(raw, &peerRecords); err != nil {
		return 0, err
	}
	added := 0
	s.mu.Lock()
	for _, rec := range peerRecords {
		if rec.FileID == "" {
			continue
		}
		if _, exists := s.files[rec.FileID]; exists {
			continue
		}
		rec.LocalSaved = false
		s.files[rec.FileID] = rec
		added++
	}
	if added > 0 {
		err := s.persistManifestLocked()
		s.mu.Unlock()
		return added, err
	}
	s.mu.Unlock()
	return 0, nil
}
