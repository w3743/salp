package updater

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"

	"google.golang.org/protobuf/encoding/protojson"

	"github.com/w3743/salp/pkg/identity"
	"github.com/w3743/salp/pkg/pluginhost/pb"
	"github.com/w3743/salp/pkg/transport"
)

// OfficialIndexProtocolID is the stream protocol used to exchange the signed
// official index between nodes.
const OfficialIndexProtocolID = "/salp/official-index/1.0"

// OfficialIndexStore persists the latest verified official index and applies
// its network-wide revocation lists to the trust store.
type OfficialIndexStore struct {
	mu      sync.Mutex
	path    string
	trust   *identity.TrustStore
	current *pb.OfficialIndexEntry
	seq     uint64
}

// OpenOfficialIndexStore opens a persisted official index store in dir and
// verifies any previously saved index against trust.
func OpenOfficialIndexStore(dir string, trust *identity.TrustStore) (*OfficialIndexStore, error) {
	if trust == nil {
		return nil, errors.New("updater: nil trust store")
	}
	s := &OfficialIndexStore{trust: trust}
	if dir == "" {
		return s, nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	s.path = filepath.Join(dir, "official-index.json")
	raw, err := os.ReadFile(s.path)
	if err != nil {
		if os.IsNotExist(err) {
			return s, nil
		}
		return nil, err
	}
	e := &pb.OfficialIndexEntry{}
	if err := protojson.Unmarshal(raw, e); err != nil {
		return nil, fmt.Errorf("updater: decode official index: %w", err)
	}
	if err := VerifyOfficialIndex(e, trust, time.Now()); err != nil {
		return nil, fmt.Errorf("updater: verify persisted official index: %w", err)
	}
	s.current = e
	s.seq = e.GetSequence()
	ApplyOfficialRevocations(e, trust)
	return s, nil
}

// Apply verifies e, rejects sequence rollback, persists it and applies its
// emergency revocations to the trust store.
func (s *OfficialIndexStore) Apply(e *pb.OfficialIndexEntry, now time.Time) error {
	if e == nil {
		return fmt.Errorf("%w: nil entry", ErrInvalidIndex)
	}
	if err := VerifyOfficialIndex(e, s.trust, now); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if e.GetSequence() != 0 && s.seq != 0 && e.GetSequence() < s.seq {
		return fmt.Errorf("%w: sequence rollback %d < %d", ErrReplay, e.GetSequence(), s.seq)
	}
	// SALP-L28: sequence 0 is floor-only — once a sequenced entry is applied
	// it never overwrites Current() (and is not persisted), so an unsigned-
	// order seq=0 gossip entry cannot downgrade the anti-downgrade floor.
	if e.GetSequence() == 0 && s.seq > 0 {
		ApplyOfficialRevocations(e, s.trust)
		return nil
	}
	if s.path != "" {
		raw, err := protojson.Marshal(e)
		if err != nil {
			return err
		}
		tmp, err := os.CreateTemp(filepath.Dir(s.path), ".official-*")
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
		if _, err := tmp.Write(raw); err != nil {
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
	}
	s.current = e
	if e.GetSequence() != 0 {
		s.seq = e.GetSequence()
	}
	ApplyOfficialRevocations(e, s.trust)
	return nil
}

// Current returns the latest applied official index entry, or nil.
func (s *OfficialIndexStore) Current() *pb.OfficialIndexEntry {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.current
}

// HandleGossipStream verifies and merges an incoming official index, then
// replies with the current local official index.
func (s *OfficialIndexStore) HandleGossipStream(ctx context.Context, stream transport.Stream) error {
	if stream == nil {
		return errors.New("updater: nil official index stream")
	}
	r := bufio.NewReaderSize(io.LimitReader(stream, 8<<20), 4096)
	for {
		line, err := r.ReadBytes('\n')
		if len(line) > 0 {
			trimmed := trimLine(line)
			if len(trimmed) == 0 {
				break
			}
			entry := &pb.OfficialIndexEntry{}
			if jerr := protojson.Unmarshal(trimmed, entry); jerr == nil {
				_ = s.Apply(entry, time.Now())
			}
		}
		if err != nil {
			break
		}
	}
	return s.writeGossip(stream)
}

// SyncWithPeer exchanges the official index with peerID. It returns true when
// a newer remote index was applied.
func (s *OfficialIndexStore) SyncWithPeer(ctx context.Context, mux transport.StreamMux, peerID string) (bool, error) {
	if mux == nil || peerID == "" {
		return false, errors.New("updater: mux and peerID required")
	}
	stream, err := mux.OpenStream(ctx, peerID, OfficialIndexProtocolID)
	if err != nil {
		return false, err
	}
	defer stream.Close()
	if err := s.writeGossip(stream); err != nil {
		return false, err
	}
	before := s.Current()
	beforeSeq := uint64(0)
	if before != nil {
		beforeSeq = before.GetSequence()
	}
	r := bufio.NewReaderSize(io.LimitReader(stream, 8<<20), 4096)
	for {
		line, rerr := r.ReadBytes('\n')
		if len(line) > 0 {
			trimmed := trimLine(line)
			if len(trimmed) == 0 {
				break
			}
			entry := &pb.OfficialIndexEntry{}
			if jerr := protojson.Unmarshal(trimmed, entry); jerr == nil {
				_ = s.Apply(entry, time.Now())
			}
		}
		if rerr != nil {
			break
		}
	}
	after := s.Current()
	return after != nil && after.GetSequence() > beforeSeq, nil
}

func (s *OfficialIndexStore) writeGossip(w io.Writer) error {
	cur := s.Current()
	if cur != nil {
		raw, err := protojson.Marshal(cur)
		if err != nil {
			return err
		}
		if _, err := w.Write(append(raw, '\n')); err != nil {
			return err
		}
	}
	_, err := w.Write([]byte("\n"))
	return err
}
