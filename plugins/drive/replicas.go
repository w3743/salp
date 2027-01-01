package drive

import (
	"errors"
	"fmt"
	"sort"
	"strings"
)

// ReplicaHealth summarizes whether a stored file meets its target peer replica
// count, keeping local persistence separate from confirmed remote replicas.
type ReplicaHealth struct {
	FileID          string   `json:"file_id"`
	Name            string   `json:"name"`
	LocalSaved      bool     `json:"local_saved"`
	TargetReplicas  int      `json:"target_replicas"`
	ConfirmedCount  int      `json:"confirmed_count"`
	ConfirmedPeers  []string `json:"confirmed_peers,omitempty"`
	UnderReplicated bool     `json:"under_replicated"`
	// LiveChecked is true when the health entry was produced by actually
	// probing peers (CheckReplicaHealthLive). VerifiedPeers holds confirmed
	// peers that answered and served every chunk; StalePeers are claimed
	// replicas that failed the probe.
	LiveChecked   bool     `json:"live_checked,omitempty"`
	VerifiedPeers []string `json:"verified_peers,omitempty"`
	StalePeers    []string `json:"stale_peers,omitempty"`
}

// CheckReplicaHealth evaluates every stored file against targetReplicas and
// returns deterministic health entries so callers can warn when replicas fall
// below the requested redundancy.
func (s *Service) CheckReplicaHealth(targetReplicas int) []ReplicaHealth {
	if targetReplicas <= 0 {
		targetReplicas = 1
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]ReplicaHealth, 0, len(s.files))
	for _, f := range s.files {
		if f.Deleted {
			continue
		}
		peers := append([]string(nil), f.ConfirmedPeers...)
		sort.Strings(peers)
		out = append(out, ReplicaHealth{
			FileID:          f.FileID,
			Name:            f.Name,
			LocalSaved:      f.LocalSaved,
			TargetReplicas:  targetReplicas,
			ConfirmedCount:  len(peers),
			ConfirmedPeers:  peers,
			UnderReplicated: len(peers) < targetReplicas,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].FileID < out[j].FileID })
	return out
}

// RevokeReplicaPeer removes remotePeer from fileID's confirmed replica list and
// persists the updated manifest atomically so share revocation is auditable.
func (s *Service) RevokeReplicaPeer(fileID, remotePeer string) error {
	fileID = strings.ToLower(strings.TrimSpace(fileID))
	remotePeer = strings.TrimSpace(remotePeer)
	if !isHexSHA256(fileID) || remotePeer == "" {
		return errors.New("drive: invalid file_id or remote peer")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.files[fileID]
	if !ok {
		return fmt.Errorf("drive: unknown file %q", fileID)
	}
	filtered := make([]string, 0, len(rec.ConfirmedPeers))
	removed := false
	for _, p := range rec.ConfirmedPeers {
		if p == remotePeer {
			removed = true
			continue
		}
		filtered = append(filtered, p)
	}
	if !removed {
		return nil
	}
	prev := rec
	rec.ConfirmedPeers = filtered
	s.files[fileID] = rec
	if err := s.persistManifestLocked(); err != nil {
		s.files[fileID] = prev
		return err
	}
	return nil
}
