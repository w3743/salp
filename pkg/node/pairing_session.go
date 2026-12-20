package node

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	pairingSessionMaxActive = 16
	pairingSessionTTL       = 2 * time.Minute
	pairingMinNonceBytes    = 16
)

// PairingState describes the lifecycle state of a copy-free SAS pairing session.
type PairingState string

const (
	PairingPending   PairingState = "pending"
	PairingApproved  PairingState = "approved"
	PairingRejected  PairingState = "rejected"
	PairingCancelled PairingState = "cancelled"
	PairingExpired   PairingState = "expired"
)

var (
	errPairingNotFound    = errors.New("pairing: session not found")
	errPairingNotPending  = errors.New("pairing: session is no longer pending")
	errPairingExpired     = errors.New("pairing: session expired")
	errPairingSASMismatch = errors.New("pairing: short authentication string mismatch")
	errPairingDuplicate   = errors.New("pairing: requester already has a pending session")
	errPairingLimit       = errors.New("pairing: active session limit reached")
)

// ComputePairingSAS derives a symmetric 6-digit short authentication string
// bound to both Ed25519 public keys and a random session nonce. Both peers
// obtain the exact same code regardless of argument order.
func ComputePairingSAS(pubA, pubB ed25519.PublicKey, nonce []byte) (string, error) {
	if len(pubA) != ed25519.PublicKeySize || len(pubB) != ed25519.PublicKeySize {
		return "", errors.New("pairing: invalid Ed25519 public key length")
	}
	if len(nonce) < pairingMinNonceBytes {
		return "", errors.New("pairing: session nonce too short")
	}
	first, second := pubA, pubB
	if bytes.Compare(pubA, pubB) > 0 {
		first, second = pubB, pubA
	}
	h := sha256.New()
	h.Write([]byte("salp/lan-pairing-sas-v1\x00"))
	h.Write(first)
	h.Write(second)
	h.Write(nonce)
	sum := h.Sum(nil)
	code := binary.BigEndian.Uint32(sum[:4]) % 1_000_000
	return fmt.Sprintf("%06d", code), nil
}

// PairingSession holds the bounded metadata of a single pairing attempt.
type PairingSession struct {
	ID              string       `json:"session_id"`
	RequesterPeerID string       `json:"requester_peer_id"`
	RequesterPub    []byte       `json:"-"`
	OwnerPub        []byte       `json:"-"`
	Nonce           []byte       `json:"-"`
	SAS             string       `json:"sas"`
	State           PairingState `json:"state"`
	CreatedAt       int64        `json:"created_at"`
	ExpiresAt       int64        `json:"expires_at"`
}

func (s *PairingSession) clone() PairingSession {
	c := *s
	c.RequesterPub = append([]byte(nil), s.RequesterPub...)
	c.OwnerPub = append([]byte(nil), s.OwnerPub...)
	c.Nonce = append([]byte(nil), s.Nonce...)
	return c
}

// PairingSessionManager manages time-limited, single-use SAS pairing sessions
// for copy-free device onboarding. Every terminal transition is irreversible to
// prevent replay.
type PairingSessionManager struct {
	mu          sync.Mutex
	maxSessions int
	ttl         time.Duration
	sessions    map[string]*PairingSession
}

// NewPairingSessionManager creates a bounded SAS pairing session manager.
func NewPairingSessionManager() *PairingSessionManager {
	return &PairingSessionManager{
		maxSessions: pairingSessionMaxActive,
		ttl:         pairingSessionTTL,
		sessions:    make(map[string]*PairingSession),
	}
}

// Create starts a new pending pairing session bound to requesterPub and ownerPub.
func (m *PairingSessionManager) Create(requesterPeerID string, requesterPub, ownerPub ed25519.PublicKey, now time.Time) (PairingSession, error) {
	requesterPeerID = strings.TrimSpace(requesterPeerID)
	if requesterPeerID == "" || len(requesterPeerID) > 128 {
		return PairingSession{}, errors.New("pairing: invalid requester_peer_id")
	}
	if len(requesterPub) != ed25519.PublicKeySize || len(ownerPub) != ed25519.PublicKeySize {
		return PairingSession{}, errors.New("pairing: invalid Ed25519 public key length")
	}
	if bytes.Equal(requesterPub, ownerPub) {
		return PairingSession{}, errors.New("pairing: requester and owner keys must differ")
	}
	var idBytes [16]byte
	var nonce [32]byte
	if _, err := rand.Read(idBytes[:]); err != nil {
		return PairingSession{}, err
	}
	if _, err := rand.Read(nonce[:]); err != nil {
		return PairingSession{}, err
	}
	sas, err := ComputePairingSAS(requesterPub, ownerPub, nonce[:])
	if err != nil {
		return PairingSession{}, err
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	m.expireLocked(now)
	pending := 0
	for _, s := range m.sessions {
		if s.State == PairingPending {
			pending++
			if s.RequesterPeerID == requesterPeerID {
				return PairingSession{}, errPairingDuplicate
			}
		}
	}
	if pending >= m.maxSessions {
		return PairingSession{}, errPairingLimit
	}
	sess := &PairingSession{
		ID:              hex.EncodeToString(idBytes[:]),
		RequesterPeerID: requesterPeerID,
		RequesterPub:    append([]byte(nil), requesterPub...),
		OwnerPub:        append([]byte(nil), ownerPub...),
		Nonce:           append([]byte(nil), nonce[:]...),
		SAS:             sas,
		State:           PairingPending,
		CreatedAt:       now.Unix(),
		ExpiresAt:       now.Add(m.ttl).Unix(),
	}
	m.sessions[sess.ID] = sess
	return sess.clone(), nil
}

// Approve transitions a pending session to approved iff it has not expired and
// expectedSAS matches the session SAS in constant time.
func (m *PairingSessionManager) Approve(sessionID, expectedSAS string, now time.Time) (PairingSession, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.expireLocked(now)
	sess, ok := m.sessions[sessionID]
	if !ok {
		return PairingSession{}, errPairingNotFound
	}
	if sess.State == PairingExpired {
		return PairingSession{}, errPairingExpired
	}
	if sess.State != PairingPending {
		return PairingSession{}, errPairingNotPending
	}
	if subtle.ConstantTimeCompare([]byte(sess.SAS), []byte(strings.TrimSpace(expectedSAS))) != 1 {
		return PairingSession{}, errPairingSASMismatch
	}
	sess.State = PairingApproved
	return sess.clone(), nil
}

// Reject transitions a pending session to rejected.
func (m *PairingSessionManager) Reject(sessionID string, now time.Time) (PairingSession, error) {
	return m.transition(sessionID, PairingRejected, now)
}

// Cancel transitions a pending session to cancelled.
func (m *PairingSessionManager) Cancel(sessionID string, now time.Time) (PairingSession, error) {
	return m.transition(sessionID, PairingCancelled, now)
}

func (m *PairingSessionManager) transition(sessionID string, target PairingState, now time.Time) (PairingSession, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.expireLocked(now)
	sess, ok := m.sessions[sessionID]
	if !ok {
		return PairingSession{}, errPairingNotFound
	}
	if sess.State == PairingExpired {
		return PairingSession{}, errPairingExpired
	}
	if sess.State != PairingPending {
		return PairingSession{}, errPairingNotPending
	}
	sess.State = target
	return sess.clone(), nil
}

// Get returns a copy of sessionID after applying expiration checks.
func (m *PairingSessionManager) Get(sessionID string, now time.Time) (PairingSession, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.expireLocked(now)
	sess, ok := m.sessions[sessionID]
	if !ok {
		return PairingSession{}, false
	}
	return sess.clone(), true
}

// List returns copies of all tracked sessions after expiring stale pending ones.
func (m *PairingSessionManager) List(now time.Time) []PairingSession {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.expireLocked(now)
	out := make([]PairingSession, 0, len(m.sessions))
	for _, s := range m.sessions {
		out = append(out, s.clone())
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAt != out[j].CreatedAt {
			return out[i].CreatedAt < out[j].CreatedAt
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// CleanupExpired transitions expired pending sessions and removes terminal
// sessions older than one TTL past expiry.
func (m *PairingSessionManager) CleanupExpired(now time.Time) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	changed := m.expireLocked(now)
	evictBefore := now.Add(-m.ttl).Unix()
	for id, s := range m.sessions {
		if s.State != PairingPending && s.ExpiresAt < evictBefore {
			delete(m.sessions, id)
			changed++
		}
	}
	return changed
}

func (m *PairingSessionManager) expireLocked(now time.Time) int {
	nowUnix := now.Unix()
	n := 0
	for _, s := range m.sessions {
		if s.State == PairingPending && nowUnix >= s.ExpiresAt {
			s.State = PairingExpired
			n++
		}
	}
	return n
}
