// Package mailbox implements a business-agnostic blind envelope store. It only
// stores opaque ciphertext addressed to a recipient public key; it never
// interprets chat, file or other application payloads.
package mailbox

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"sync"
	"time"
)

// BlindEnvelope is an opaque, encrypted message stored by relays.
type BlindEnvelope struct {
	EnvelopeID      string   `json:"envelope_id"`
	ProtocolID      string   `json:"protocol_id"`
	RecipientPubKey []byte   `json:"recipient_pubkey"`
	SenderPubKey    []byte   `json:"sender_pubkey"`
	Ciphertext      []byte   `json:"ciphertext"`
	ExpireAt        int64    `json:"expire_at"`
	ReplicaPeers    []string `json:"replica_peers,omitempty"`
}

// MaxReplicaPeers bounds the replica fan-out list of a blind envelope
// (SALP-I10).
const MaxReplicaPeers = 8

// ErrNotFound is returned when an envelope does not exist.
var ErrNotFound = errors.New("mailbox: envelope not found")

// ErrExpired is returned when an envelope is past its expiry.
var ErrExpired = errors.New("mailbox: envelope expired")

// ErrInvalid is returned for structurally invalid envelopes.
var ErrInvalid = errors.New("mailbox: invalid envelope")

// Store persists blind envelopes to an optional directory and enforces
// per-recipient and total capacity limits.
type inboxKey struct{ protocol, recipient string }

type Store struct {
	mu                 sync.Mutex
	dir                string
	envs               map[string]BlindEnvelope
	inboxes            map[inboxKey]map[string]struct{}
	counts             map[string]int
	maxPerRecipient    int
	maxTotal           int
	maxCiphertextBytes int
	now                func() time.Time
}

// NewStore opens or creates a store. A blank dir creates an in-memory store.
func NewStore(dir string) (*Store, error) {
	s := &Store{
		dir:                dir,
		envs:               make(map[string]BlindEnvelope),
		inboxes:            make(map[inboxKey]map[string]struct{}),
		counts:             make(map[string]int),
		maxPerRecipient:    1024,
		maxTotal:           100000,
		maxCiphertextBytes: 1 << 20,
		now:                time.Now,
	}
	if dir == "" {
		return s, nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	path := filepath.Join(dir, "mailbox.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return s, nil
		}
		return nil, err
	}
	var persisted struct {
		Envelopes []BlindEnvelope `json:"envelopes"`
	}
	if err := json.Unmarshal(raw, &persisted); err != nil {
		return nil, fmt.Errorf("mailbox: decode state: %w", err)
	}
	for _, env := range persisted.Envelopes {
		s.indexEnvelopeLocked(env)
	}
	return s, nil
}

// DefaultStore is an in-memory store used by package-level helpers.
var DefaultStore, _ = NewStore("")

func (s *Store) indexEnvelopeLocked(env BlindEnvelope) {
	if _, exists := s.envs[env.EnvelopeID]; exists {
		s.removeEnvelopeLocked(env.EnvelopeID)
	}
	key := inboxKey{env.ProtocolID, string(env.RecipientPubKey)}
	if s.inboxes[key] == nil {
		s.inboxes[key] = make(map[string]struct{})
	}
	s.inboxes[key][env.EnvelopeID] = struct{}{}
	s.counts[key.recipient]++
	s.envs[env.EnvelopeID] = env
}

func (s *Store) removeEnvelopeLocked(id string) {
	env := s.envs[id]
	key := inboxKey{env.ProtocolID, string(env.RecipientPubKey)}
	delete(s.inboxes[key], id)
	if len(s.inboxes[key]) == 0 {
		delete(s.inboxes, key)
	}
	s.counts[key.recipient]--
	if s.counts[key.recipient] == 0 {
		delete(s.counts, key.recipient)
	}
	delete(s.envs, id)
}

func cloneEnvelope(env BlindEnvelope) BlindEnvelope {
	env.SenderPubKey = slices.Clone(env.SenderPubKey)
	env.RecipientPubKey = slices.Clone(env.RecipientPubKey)
	env.Ciphertext = slices.Clone(env.Ciphertext)
	env.ReplicaPeers = slices.Clone(env.ReplicaPeers)
	return env
}

// PutEnvelope validates and persists an envelope.
func (s *Store) PutEnvelope(ctx context.Context, env BlindEnvelope) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if env.EnvelopeID == "" || env.ProtocolID == "" || len(env.RecipientPubKey) == 0 || len(env.Ciphertext) == 0 {
		return fmt.Errorf("%w: missing required field", ErrInvalid)
	}
	// SALP-I10: a blind sender must be identifiable and the replica fan-out
	// bounded; unbounded sender/replica lists are fill vectors.
	if len(env.SenderPubKey) == 0 {
		return fmt.Errorf("%w: missing sender public key", ErrInvalid)
	}
	if len(env.ReplicaPeers) > MaxReplicaPeers {
		return fmt.Errorf("%w: replica peers exceed %d", ErrInvalid, MaxReplicaPeers)
	}
	// SALP-M12 item 4: the blind mailbox has no ack, so a per-sender window
	// is the fill-vector control for PutEnvelope.
	if !defaultBlindSenderLimiter.allow(string(env.SenderPubKey)) {
		return ErrBlindSenderRateLimited
	}
	// SALP-M11: the IPC path needs a byte bound (the WASM 16MiB limit never
	// applied here), so oversized ciphertexts are rejected at the door.
	if s.maxCiphertextBytes > 0 && len(env.Ciphertext) > s.maxCiphertextBytes {
		return fmt.Errorf("%w: ciphertext exceeds %d bytes", ErrInvalid, s.maxCiphertextBytes)
	}
	now := s.now().Unix()
	if env.ExpireAt != 0 && env.ExpireAt <= now {
		return ErrExpired
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	// SALP-M11: lazy eviction so expired envelopes stop occupying quota
	// between scheduled GC passes.
	s.deleteExpiredLocked(now)
	if existing, ok := s.envs[env.EnvelopeID]; ok {
		if string(existing.Ciphertext) == string(env.Ciphertext) && existing.ProtocolID == env.ProtocolID {
			// SALP-M13: idempotency compares the recipient too; a different
			// recipient under the same ID is a collision, not a silent success.
			if !bytes.Equal(existing.RecipientPubKey, env.RecipientPubKey) {
				return fmt.Errorf("%w: envelope id collision (recipient)", ErrInvalid)
			}
			// SALP-M13: a later expiry extends the promised TTL; an earlier
			// one is rejected so commitments never shrink silently.
			if env.ExpireAt > existing.ExpireAt {
				updated := existing
				updated.ExpireAt = env.ExpireAt
				s.indexEnvelopeLocked(cloneEnvelope(updated))
				return s.persistLocked()
			}
			if env.ExpireAt != 0 && env.ExpireAt < existing.ExpireAt {
				return fmt.Errorf("%w: envelope id expiry shrink rejected", ErrInvalid)
			}
			return nil
		}
		return fmt.Errorf("%w: envelope id collision", ErrInvalid)
	}
	if s.maxTotal > 0 && len(s.envs) >= s.maxTotal {
		return fmt.Errorf("%w: store capacity reached", ErrInvalid)
	}
	if s.maxPerRecipient > 0 && s.counts[string(env.RecipientPubKey)] >= s.maxPerRecipient {
		return fmt.Errorf("%w: recipient capacity reached", ErrInvalid)
	}
	s.indexEnvelopeLocked(cloneEnvelope(env))
	return s.persistLocked()
}

// PullEnvelopes returns envelopes for protocolID and recipientPub sorted by
// EnvelopeID, starting strictly after cursor, up to limit.
func (s *Store) PullEnvelopes(ctx context.Context, protocolID string, recipientPub []byte, cursor string, limit int) ([]BlindEnvelope, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if limit <= 0 {
		limit = 100
	}
	now := s.now().Unix()
	s.mu.Lock()
	defer s.mu.Unlock()
	inbox := s.inboxes[inboxKey{protocolID, string(recipientPub)}]
	matched := make([]BlindEnvelope, 0, len(inbox))
	for id := range inbox {
		env := s.envs[id]
		if env.ExpireAt != 0 && env.ExpireAt <= now {
			continue
		}
		matched = append(matched, env)
	}
	sort.Slice(matched, func(i, j int) bool { return matched[i].EnvelopeID < matched[j].EnvelopeID })
	start := 0
	if cursor != "" {
		start = sort.Search(len(matched), func(i int) bool { return matched[i].EnvelopeID > cursor })
	}
	if start >= len(matched) {
		return []BlindEnvelope{}, nil
	}
	end := start + min(limit, len(matched)-start)
	out := make([]BlindEnvelope, end-start)
	for i := range out {
		out[i] = cloneEnvelope(matched[start+i])
	}
	return out, nil
}

// AckEnvelope removes an envelope after it has been delivered and
// acknowledged by the recipient.
func (s *Store) AckEnvelope(ctx context.Context, envelopeID string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if envelopeID == "" {
		return fmt.Errorf("%w: empty envelope id", ErrInvalid)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.envs[envelopeID]; !ok {
		return ErrNotFound
	}
	s.removeEnvelopeLocked(envelopeID)
	return s.persistLocked()
}

// DeleteExpired removes all expired envelopes and returns the count removed.
func (s *Store) DeleteExpired(now int64) int {
	if now == 0 {
		now = s.now().Unix()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.deleteExpiredLocked(now)
}

func (s *Store) deleteExpiredLocked(now int64) int {
	removed := 0
	for id, env := range s.envs {
		if env.ExpireAt != 0 && env.ExpireAt <= now {
			s.removeEnvelopeLocked(id)
			removed++
		}
	}
	if removed > 0 {
		_ = s.persistLocked()
	}
	return removed
}

// PutReplica stores a replicated copy; replicas are not re-replicated because
// ReplicaPeers is preserved but the envelope is not forwarded by this call.
func (s *Store) PutReplica(ctx context.Context, env BlindEnvelope) error {
	return s.PutEnvelope(ctx, env)
}

// Len returns the number of stored envelopes.
func (s *Store) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.envs)
}

// CursorFor returns an opaque cursor for an envelope, allowing callers that
// only track the last delivered envelope to continue paging.
func CursorFor(env BlindEnvelope) string { return env.EnvelopeID }

// IDForCiphertext derives a deterministic envelope ID from ciphertext and
// recipient key, useful for idempotent submissions.
func IDForCiphertext(recipientPub, ciphertext []byte) string {
	h := sha256.New()
	h.Write(recipientPub)
	h.Write([]byte{0})
	h.Write(ciphertext)
	return hex.EncodeToString(h.Sum(nil)[:16])
}

func (s *Store) persistLocked() error {
	if s.dir == "" {
		return nil
	}
	ids := make([]string, 0, len(s.envs))
	for id := range s.envs {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	persisted := struct {
		Envelopes []BlindEnvelope `json:"envelopes"`
	}{Envelopes: make([]BlindEnvelope, 0, len(ids))}
	for _, id := range ids {
		persisted.Envelopes = append(persisted.Envelopes, s.envs[id])
	}
	raw, err := json.Marshal(persisted)
	if err != nil {
		return err
	}
	path := filepath.Join(s.dir, "mailbox.json")
	tmp, err := os.CreateTemp(s.dir, ".mailbox-*")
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
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// Package-level helpers operate on DefaultStore.

// PutEnvelope stores an envelope in DefaultStore.
func PutEnvelope(ctx context.Context, env BlindEnvelope) error {
	return DefaultStore.PutEnvelope(ctx, env)
}

// PullEnvelopes pulls from DefaultStore.
func PullEnvelopes(ctx context.Context, protocolID string, recipientPub []byte, cursor string, limit int) ([]BlindEnvelope, error) {
	return DefaultStore.PullEnvelopes(ctx, protocolID, recipientPub, cursor, limit)
}

// AckEnvelope acknowledges an envelope in DefaultStore.
func AckEnvelope(ctx context.Context, envelopeID string) error {
	return DefaultStore.AckEnvelope(ctx, envelopeID)
}
