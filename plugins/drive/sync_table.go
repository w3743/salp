package drive

import (
	"encoding/json"
	"errors"
	"net"
)

// SyncFileTable exchanges group file tables over conn (#38/F8): sends the
// local records for groupID via the wire "list" op, then merges the peer's
// records into the local index. Peer records arrive known-but-unsaved
// (LocalSaved=false); chunked pull happens on demand through
// FetchFileFromPeer. Local records win on conflict (richer local state).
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
