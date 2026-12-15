package updater

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// Slot describes one immutable official plugin artifact slot.
type Slot struct {
	Version string `json:"version"`
	SHA256  string `json:"sha256"`
	Size    uint64 `json:"size"`
	// Manifest optionally stores the signed official plugin manifest that
	// belongs to this slot artifact.
	Manifest []byte `json:"manifest,omitempty"`
}

// PluginSlotState is the A/B slot state for one official plugin.
type PluginSlotState struct {
	PluginID string `json:"plugin_id"`
	Active   string `json:"active"` // "a", "b" or "" before first activation
	A        Slot   `json:"a"`
	B        Slot   `json:"b"`
}

// PluginSlotStore manages A/B artifact slots for official plugins. New
// versions are staged into the inactive slot and activated only after their
// artifact hash has been verified; activation can be rolled back.
type PluginSlotStore struct {
	mu     sync.Mutex
	dir    string
	path   string
	states map[string]*PluginSlotState
}

// OpenPluginSlotStore opens or creates an A/B plugin slot store.
func OpenPluginSlotStore(dir string) (*PluginSlotStore, error) {
	s := &PluginSlotStore{dir: dir, states: make(map[string]*PluginSlotState)}
	if dir == "" {
		return s, nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	s.path = filepath.Join(dir, "slots.json")
	raw, err := os.ReadFile(s.path)
	if err != nil {
		if os.IsNotExist(err) {
			return s, nil
		}
		return nil, err
	}
	if err := json.Unmarshal(raw, &s.states); err != nil {
		return nil, fmt.Errorf("updater: decode slot state: %w", err)
	}
	return s, nil
}

func validPluginPathID(id string) bool {
	if id == "" || len(id) > 128 {
		return false
	}
	for _, c := range id {
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_') {
			return false
		}
	}
	return id != "." && id != ".."
}

func (s *PluginSlotStore) state(pluginID string) *PluginSlotState {
	st := s.states[pluginID]
	if st == nil {
		st = &PluginSlotState{PluginID: pluginID}
		s.states[pluginID] = st
	}
	st.PluginID = pluginID
	return st
}

func (st *PluginSlotState) slot(slot string) *Slot {
	if slot == "b" {
		return &st.B
	}
	return &st.A
}

func (s *PluginSlotStore) artifactPath(pluginID, slot string) string {
	return filepath.Join(s.dir, "artifacts", pluginID, slot+".bin")
}

// Stage writes artifact into the inactive slot and records its version/hash.
func (s *PluginSlotStore) Stage(pluginID, version string, artifact []byte) (string, error) {
	if !validPluginPathID(pluginID) || strings.TrimSpace(version) == "" || len(artifact) == 0 {
		return "", errors.New("updater: invalid plugin id, version or artifact")
	}
	sum := sha256.Sum256(artifact)
	hash := hex.EncodeToString(sum[:])
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.state(pluginID)
	slot := "a"
	if st.Active == "a" {
		slot = "b"
	}
	if s.dir != "" {
		path := s.artifactPath(pluginID, slot)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return "", err
		}
		tmp, err := os.CreateTemp(filepath.Dir(path), ".slot-*")
		if err != nil {
			return "", err
		}
		tmpName := tmp.Name()
		cleanup := true
		defer func() {
			_ = tmp.Close()
			if cleanup {
				_ = os.Remove(tmpName)
			}
		}()
		if _, err := tmp.Write(artifact); err != nil {
			return "", err
		}
		if err := tmp.Sync(); err != nil {
			return "", err
		}
		if err := tmp.Close(); err != nil {
			return "", err
		}
		if err := os.Chmod(tmpName, 0o600); err != nil {
			return "", err
		}
		if err := os.Rename(tmpName, path); err != nil {
			return "", err
		}
		cleanup = false
	}
	*st.slot(slot) = Slot{Version: version, SHA256: hash, Size: uint64(len(artifact))}
	if err := s.persistLocked(); err != nil {
		return "", err
	}
	return slot, nil
}

// StageOfficial stages an artifact together with its signed official plugin
// manifest. Verification of the manifest/trust chain is the caller's job
// before calling this method.
func (s *PluginSlotStore) StageOfficial(pluginID, version string, artifact, manifestJSON []byte) (string, error) {
	slot, err := s.Stage(pluginID, version, artifact)
	if err != nil {
		return "", err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.state(pluginID)
	st.slot(slot).Manifest = append([]byte(nil), manifestJSON...)
	if err := s.persistLocked(); err != nil {
		return "", err
	}
	return slot, nil
}

func (s *PluginSlotStore) verifySlot(pluginID, slot string, want Slot) error {
	path := s.artifactPath(pluginID, slot)
	raw, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("updater: slot %s artifact missing: %w", slot, err)
	}
	sum := sha256.Sum256(raw)
	if hex.EncodeToString(sum[:]) != strings.ToLower(want.SHA256) || uint64(len(raw)) != want.Size {
		return fmt.Errorf("updater: slot %s artifact integrity mismatch", slot)
	}
	return nil
}

// Activate switches the active slot to the staged inactive slot after
// verifying its artifact integrity.
func (s *PluginSlotStore) Activate(pluginID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	st, ok := s.states[pluginID]
	if !ok {
		return fmt.Errorf("updater: no slot state for plugin %q", pluginID)
	}
	next := "a"
	if st.Active == "a" {
		next = "b"
	}
	want := *st.slot(next)
	if want.Version == "" {
		return fmt.Errorf("updater: slot %s is empty", next)
	}
	if err := s.verifySlot(pluginID, next, want); err != nil {
		return err
	}
	st.Active = next
	return s.persistLocked()
}

// Rollback switches back to the other slot if it contains a valid artifact.
func (s *PluginSlotStore) Rollback(pluginID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	st, ok := s.states[pluginID]
	if !ok || st.Active == "" {
		return fmt.Errorf("updater: no active slot for plugin %q", pluginID)
	}
	prev := "b"
	if st.Active == "b" {
		prev = "a"
	}
	want := *st.slot(prev)
	if want.Version == "" {
		return fmt.Errorf("updater: previous slot %s is empty", prev)
	}
	if err := s.verifySlot(pluginID, prev, want); err != nil {
		return err
	}
	st.Active = prev
	return s.persistLocked()
}

// Active returns the active slot description, its verified artifact bytes and
// the active slot name.
func (s *PluginSlotStore) Active(pluginID string) (Slot, string, []byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st, ok := s.states[pluginID]
	if !ok || st.Active == "" {
		return Slot{}, "", nil, fmt.Errorf("updater: plugin %q has no active slot", pluginID)
	}
	want := *st.slot(st.Active)
	if err := s.verifySlot(pluginID, st.Active, want); err != nil {
		return Slot{}, "", nil, err
	}
	raw, err := os.ReadFile(s.artifactPath(pluginID, st.Active))
	if err != nil {
		return Slot{}, "", nil, err
	}
	return want, st.Active, raw, nil
}

// State returns a copy of the slot state for pluginID.
func (s *PluginSlotStore) State(pluginID string) (PluginSlotState, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st, ok := s.states[pluginID]
	if !ok {
		return PluginSlotState{}, false
	}
	return *st, true
}

func (s *PluginSlotStore) persistLocked() error {
	if s.path == "" {
		return nil
	}
	data, err := json.MarshalIndent(s.states, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(s.path), ".slots-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		_ = tmp.Close()
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpName, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmpName, s.path); err != nil {
		return err
	}
	cleanup = false
	return nil
}
