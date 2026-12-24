package mailbox

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/w3743/salp/pkg/sealer"
)

const SlotMaxPage = 32
const slotMaxRecords = 8192
const slotMaxPerSlot = 128

var ErrAckDenied = errors.New("mailbox acknowledgment denied")
var ErrSlotCapacity = errors.New("mailbox capacity reached")

// ErrSlotRateLimited reports a peer exceeding its per-window put budget
// (SALP-M12 item 1: the slot RPC authorizes by seed knowledge alone, so a
// rate limit bounds what a stranger can fill).
var ErrSlotRateLimited = errors.New("mailbox slot put rate limit exceeded")

// ErrBlindSenderRateLimited reports a sender exceeding its per-window
// blind-store put budget (SALP-M12 item 4).
var ErrBlindSenderRateLimited = errors.New("mailbox blind sender rate limit exceeded")

// defaultBlindSenderLimiter bounds blind-store puts per sender key.
var defaultBlindSenderLimiter = newSlotPeerLimiter(time.Minute, 60)

type SlotEnvelope struct {
	EnvelopeID     string `json:"envelope_id"`
	SlotID         string `json:"slot_id"`
	Ciphertext     []byte `json:"ciphertext"`
	AckTokenHash   string `json:"ack_token_hash"`
	CoarseExpireAt int64  `json:"coarse_expire_at"`
}

type SlotStore struct {
	mu    sync.Mutex
	dir   string
	slots map[string]map[string]SlotEnvelope
	count int
}

func validSlotHex(s string, n int) bool {
	if len(s) != 2*n {
		return false
	}
	d, e := hex.DecodeString(s)
	return e == nil && hex.EncodeToString(d) == s
}
func validSlotRecord(e SlotEnvelope, now int64) bool {
	return validSlotHex(e.SlotID, 32) && validSlotHex(e.EnvelopeID, 16) && validSlotHex(e.AckTokenHash, 32) && (len(e.Ciphertext) == 4096 || len(e.Ciphertext) == 16384) && e.CoarseExpireAt%86400 == 0 && e.CoarseExpireAt > now && e.CoarseExpireAt <= now+7*86400
}
func OpenSlotStore(dir string) (*SlotStore, error) {
	if dir == "" {
		return nil, ErrInvalid
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	files, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	s := &SlotStore{dir: dir, slots: make(map[string]map[string]SlotEnvelope)}
	now := time.Now().Unix()
	for _, f := range files {
		if !strings.HasSuffix(f.Name(), ".msg") {
			continue
		}
		info, err := f.Info()
		if err != nil {
			return nil, err
		}
		if !info.Mode().IsRegular() || info.Size() > 24000 {
			return nil, ErrInvalid
		}
		path := filepath.Join(dir, f.Name())
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		var e SlotEnvelope
		if json.Unmarshal(raw, &e) != nil || f.Name() != s.filename(e) {
			return nil, ErrInvalid
		}
		if e.CoarseExpireAt <= now {
			if err := os.Remove(path); err != nil {
				return nil, err
			}
			continue
		}
		if !validSlotRecord(e, now) {
			return nil, ErrInvalid
		}
		if s.count >= slotMaxRecords || len(s.slots[e.SlotID]) >= slotMaxPerSlot {
			return nil, ErrSlotCapacity
		}
		s.add(e)
	}
	return s, nil
}
func (s *SlotStore) filename(e SlotEnvelope) string { return e.SlotID + "-" + e.EnvelopeID + ".msg" }
func (s *SlotStore) add(e SlotEnvelope) {
	if s.slots[e.SlotID] == nil {
		s.slots[e.SlotID] = make(map[string]SlotEnvelope)
	}
	s.slots[e.SlotID][e.EnvelopeID] = e
	s.count++
}
func (s *SlotStore) remove(e SlotEnvelope) error {
	if err := os.Remove(filepath.Join(s.dir, s.filename(e))); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	delete(s.slots[e.SlotID], e.EnvelopeID)
	if len(s.slots[e.SlotID]) == 0 {
		delete(s.slots, e.SlotID)
	}
	s.count--
	return nil
}
func (s *SlotStore) Put(ctx context.Context, e SlotEnvelope) error {
	now := time.Now().Unix()
	if !validSlotRecord(e, now) {
		return ErrInvalid
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	for _, old := range s.slots[e.SlotID] {
		if old.CoarseExpireAt <= now {
			if err := s.remove(old); err != nil {
				return err
			}
		}
	}
	if old, ok := s.slots[e.SlotID][e.EnvelopeID]; ok {
		if old.AckTokenHash == e.AckTokenHash && old.CoarseExpireAt == e.CoarseExpireAt && bytes.Equal(old.Ciphertext, e.Ciphertext) {
			return nil
		}
		return ErrInvalid
	}
	if s.count >= slotMaxRecords {
		for _, entries := range s.slots {
			for _, old := range entries {
				if old.CoarseExpireAt <= now {
					if err := s.remove(old); err != nil {
						return err
					}
				}
			}
		}
	}
	if s.count >= slotMaxRecords || len(s.slots[e.SlotID]) >= slotMaxPerSlot {
		return ErrSlotCapacity
	}
	e.Ciphertext = bytes.Clone(e.Ciphertext)
	raw, err := json.Marshal(e)
	if err != nil {
		return err
	}
	if err = sealer.AtomicWriteFile(filepath.Join(s.dir, s.filename(e)), raw, 0600); err != nil {
		return err
	}
	s.add(e)
	return nil
}
func (s *SlotStore) Pull(ctx context.Context, slot, cursor string, limit int) ([]SlotEnvelope, error) {
	if !validSlotHex(slot, 32) || (cursor != "" && !validSlotHex(cursor, 16)) || limit < 0 || limit > SlotMaxPage {
		return nil, ErrInvalid
	}
	if limit == 0 {
		limit = SlotMaxPage
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	now := time.Now().Unix()
	var ids []string
	for id, e := range s.slots[slot] {
		if e.CoarseExpireAt <= now {
			if err := s.remove(e); err != nil {
				return nil, err
			}
			continue
		}
		if id > cursor {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	if len(ids) > limit {
		ids = ids[:limit]
	}
	var out []SlotEnvelope
	for _, id := range ids {
		e := s.slots[slot][id]
		e.Ciphertext = bytes.Clone(e.Ciphertext)
		out = append(out, e)
	}
	return out, nil
}
func (s *SlotStore) Ack(ctx context.Context, slot, id string, token []byte) error {
	if !validSlotHex(slot, 32) || !validSlotHex(id, 16) || len(token) != 32 {
		return ErrInvalid
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	e, ok := s.slots[slot][id]
	if !ok {
		return ErrNotFound
	}
	digest := sha256.Sum256(token)
	if subtle.ConstantTimeCompare([]byte(e.AckTokenHash), []byte(hex.EncodeToString(digest[:]))) != 1 {
		return ErrAckDenied
	}
	return s.remove(e)
}
