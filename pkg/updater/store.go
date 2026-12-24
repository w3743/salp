package updater

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"google.golang.org/protobuf/encoding/protojson"

	"github.com/w3743/salp/pkg/pluginhost/pb"
	"github.com/w3743/salp/pkg/transport"
)

// CommunityIndexProtocolID is the gossip stream protocol used to exchange
// community plugin index entries between backbone and leaf nodes.
const CommunityIndexProtocolID = "/salp/community-index/1.0"

const maxGossipFrame = 8 << 20

// IndexStore persists and gossips validated community index entries.
type IndexStore struct {
	mu      sync.RWMutex
	path    string
	guard   *CommunityGuard
	entries map[string]*pb.CommunityIndexEntry
}

// PublisherOf returns the publisher key that shipped the given artifact hash
// for the plugin from the persisted community index (SALP-L29 point 2).
func (s *IndexStore) PublisherOf(pluginID, hash string) ([]byte, bool) {
	if s == nil {
		return nil, false
	}
	hash = strings.ToLower(strings.TrimSpace(hash))
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, e := range s.entries {
		m := e.GetManifest()
		if m == nil || m.GetPluginId() != pluginID {
			continue
		}
		if strings.ToLower(strings.TrimSpace(m.GetArtifactSha256())) == hash {
			return m.GetPublisherPubkey(), true
		}
	}
	return nil, false
}

// OpenIndexStore opens (or creates) a persistent community index store in dir.
// Existing persisted entries are reloaded into guard replay state.
func OpenIndexStore(dir string, guard *CommunityGuard) (*IndexStore, error) {
	if guard == nil {
		return nil, errors.New("updater: nil community guard")
	}
	s := &IndexStore{guard: guard, entries: make(map[string]*pb.CommunityIndexEntry)}
	if dir == "" {
		return s, nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	s.path = filepath.Join(dir, "community-index.json")
	raw, err := os.ReadFile(s.path)
	if err != nil {
		if os.IsNotExist(err) {
			return s, nil
		}
		return nil, err
	}
	var frames []json.RawMessage
	if err := json.Unmarshal(raw, &frames); err != nil {
		return nil, fmt.Errorf("updater: decode community index: %w", err)
	}
	for _, frame := range frames {
		e := &pb.CommunityIndexEntry{}
		if err := protojson.Unmarshal(frame, e); err != nil {
			continue
		}
		if e.Manifest == nil {
			continue
		}
		key := e.Manifest.GetPluginId() + "@" + e.Manifest.GetVersion()
		s.entries[key] = e
		guard.AcceptLoaded(e)
	}
	return s, nil
}

// Add validates and stores a community entry, persisting it to disk.
func (s *IndexStore) Add(e *pb.CommunityIndexEntry, now time.Time) error {
	if err := s.guard.Add(e, now); err != nil {
		return err
	}
	key := e.Manifest.GetPluginId() + "@" + e.Manifest.GetVersion()
	s.mu.Lock()
	s.entries[key] = e
	err := s.persistLocked()
	s.mu.Unlock()
	return err
}

// List returns all stored entries.
func (s *IndexStore) List() []*pb.CommunityIndexEntry {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*pb.CommunityIndexEntry, 0, len(s.entries))
	for _, e := range s.entries {
		out = append(out, e)
	}
	return out
}

func (s *IndexStore) persistLocked() error {
	if s.path == "" {
		return nil
	}
	frames := make([]json.RawMessage, 0, len(s.entries))
	for _, e := range s.entries {
		raw, err := protojson.Marshal(e)
		if err != nil {
			return err
		}
		frames = append(frames, raw)
	}
	data, err := json.Marshal(frames)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(s.path), ".community-*")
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

// HandleGossipStream reads zero or more newline-delimited community entries,
// validates/merges them, and replies with the local entry set.
func (s *IndexStore) HandleGossipStream(ctx context.Context, stream transport.Stream) error {
	if stream == nil {
		return errors.New("updater: nil gossip stream")
	}
	r := bufio.NewReaderSize(io.LimitReader(stream, maxGossipFrame), 4096)
	for {
		line, err := r.ReadBytes('\n')
		if len(line) > 0 {
			trimmed := trimLine(line)
			if len(trimmed) == 0 {
				break
			}
			e := &pb.CommunityIndexEntry{}
			if jerr := protojson.Unmarshal(trimmed, e); jerr == nil && e.Manifest != nil {
				_ = s.Add(e, time.Now())
			}
		}
		if err != nil {
			break
		}
	}
	return s.writeEntries(stream, s.List())
}

// SyncWithPeer sends local entries to peerID over mux, then merges peer
// entries received in the reply. It returns the number of newly merged entries.
func (s *IndexStore) SyncWithPeer(ctx context.Context, mux transport.StreamMux, peerID string) (int, error) {
	if mux == nil || peerID == "" {
		return 0, errors.New("updater: mux and peerID required")
	}
	stream, err := mux.OpenStream(ctx, peerID, CommunityIndexProtocolID)
	if err != nil {
		return 0, err
	}
	defer stream.Close()
	if err := s.writeEntries(stream, s.List()); err != nil {
		return 0, err
	}
	if _, err := stream.Write([]byte("\n")); err != nil {
		return 0, err
	}
	r := bufio.NewReaderSize(io.LimitReader(stream, maxGossipFrame), 4096)
	before := len(s.List())
	for {
		line, rerr := r.ReadBytes('\n')
		if len(line) > 0 {
			e := &pb.CommunityIndexEntry{}
			if jerr := protojson.Unmarshal(trimLine(line), e); jerr == nil && e.Manifest != nil {
				_ = s.Add(e, time.Now())
			}
		}
		if rerr != nil {
			break
		}
	}
	after := len(s.List())
	return after - before, nil
}

func (s *IndexStore) writeEntries(w io.Writer, entries []*pb.CommunityIndexEntry) error {
	for _, e := range entries {
		raw, err := protojson.Marshal(e)
		if err != nil {
			return err
		}
		if _, err := w.Write(append(raw, '\n')); err != nil {
			return err
		}
	}
	return nil
}

func trimLine(line []byte) []byte {
	for len(line) > 0 && (line[len(line)-1] == '\n' || line[len(line)-1] == '\r') {
		line = line[:len(line)-1]
	}
	return line
}
