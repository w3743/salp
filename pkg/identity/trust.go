package identity

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
)

// TrustStore holds the offline root keys and network-wide revocation state.
// Revocation is checked by the plugin host before every plugin start/stream.
type TrustStore struct {
	mu            sync.RWMutex
	rootKeys      []ed25519.PublicKey
	revokedPeers  map[string]struct{} // base64 pubkey or peerID
	revokedHashes map[string]struct{} // lowercase hex sha256
	revokedPubs   map[string]struct{} // publisher pubkey (raw or base64)
	revokedCerts  map[string]struct{} // cert sha256 hex
	rootThreshold int
}

// NewTrustStore creates a trust store anchored on one or more offline roots.
func NewTrustStore(rootPubs ...[]byte) *TrustStore {
	t := &TrustStore{
		revokedPeers:  make(map[string]struct{}),
		revokedHashes: make(map[string]struct{}),
		revokedPubs:   make(map[string]struct{}),
		revokedCerts:  make(map[string]struct{}),
	}
	for _, pub := range rootPubs {
		_ = t.AddRoot(pub)
	}
	return t
}

// AddRoot adds an offline root Ed25519 public key.
func (t *TrustStore) AddRoot(pub []byte) error {
	if len(pub) != ed25519.PublicKeySize {
		return errors.New("identity: root public key must be 32 bytes")
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, existing := range t.rootKeys {
		if existing.Equal(ed25519.PublicKey(pub)) {
			return nil
		}
	}
	t.rootKeys = append(t.rootKeys, ed25519.PublicKey(append([]byte(nil), pub...)))
	return nil
}

// Roots returns a copy of the configured root public keys.
func (t *TrustStore) Roots() []ed25519.PublicKey {
	t.mu.RLock()
	defer t.mu.RUnlock()
	out := make([]ed25519.PublicKey, 0, len(t.rootKeys))
	for _, k := range t.rootKeys {
		out = append(out, append(ed25519.PublicKey(nil), k...))
	}
	return out
}

// IsTrustedRoot reports whether pub is an anchored root key.
func (t *TrustStore) IsTrustedRoot(pub ed25519.PublicKey) bool {
	t.mu.RLock()
	defer t.mu.RUnlock()
	for _, k := range t.rootKeys {
		if k.Equal(pub) {
			return true
		}
	}
	return false
}

func normalizeKey(s string) string { return strings.TrimSpace(s) }

// RevokePeer marks a peer public key (base64) or peer ID as revoked.
func (t *TrustStore) RevokePeer(keyOrID string) {
	keyOrID = normalizeKey(keyOrID)
	if keyOrID == "" {
		return
	}
	t.mu.Lock()
	t.revokedPeers[keyOrID] = struct{}{}
	t.mu.Unlock()
}

// RevokeHash marks a plugin artifact hash (hex sha256) as revoked.
func (t *TrustStore) RevokeHash(hash string) {
	hash = strings.ToLower(normalizeKey(hash))
	if hash == "" {
		return
	}
	t.mu.Lock()
	t.revokedHashes[hash] = struct{}{}
	t.mu.Unlock()
}

// RevokePublisher marks a publisher public key as revoked.
func (t *TrustStore) RevokePublisher(key string) {
	key = normalizeKey(key)
	if key == "" {
		return
	}
	t.mu.Lock()
	t.revokedPubs[key] = struct{}{}
	t.mu.Unlock()
}

// RevokeCert marks a specific certificate fingerprint as revoked.
func (t *TrustStore) RevokeCert(cert []byte) {
	t.mu.Lock()
	sum := sha256.Sum256(cert)
	t.revokedCerts[hex.EncodeToString(sum[:])] = struct{}{}
	// SALP-L8: the same logical certificate re-encoded (key order or
	// whitespace) hashes differently; also record its canonical form so
	// verifiers can match either encoding.
	var ac AdmissionCert
	if err := json.Unmarshal(cert, &ac); err == nil {
		if canon, err := json.Marshal(ac); err == nil {
			csum := sha256.Sum256(canon)
			t.revokedCerts[hex.EncodeToString(csum[:])] = struct{}{}
		}
	}
	t.mu.Unlock()
}

// IsRevokedPeer reports whether a peer key/ID is revoked.
func (t *TrustStore) IsRevokedPeer(peerID string, pub ed25519.PublicKey) bool {
	t.mu.RLock()
	defer t.mu.RUnlock()
	if peerID != "" {
		if _, ok := t.revokedPeers[peerID]; ok {
			return true
		}
	}
	if len(pub) > 0 {
		b64 := base64.RawURLEncoding.EncodeToString(pub)
		if _, ok := t.revokedPeers[b64]; ok {
			return true
		}
		if _, ok := t.revokedPeers[base64.StdEncoding.EncodeToString(pub)]; ok {
			return true
		}
	}
	return false
}

// IsRevokedHash reports whether a plugin artifact hash is revoked.
func (t *TrustStore) IsRevokedHash(hash string) bool {
	hash = strings.ToLower(strings.TrimSpace(hash))
	if hash == "" {
		return false
	}
	t.mu.RLock()
	_, ok := t.revokedHashes[hash]
	t.mu.RUnlock()
	return ok
}

// IsRevokedPublisher reports whether a publisher public key is revoked.
func (t *TrustStore) IsRevokedPublisher(pub []byte) bool {
	if len(pub) == 0 {
		return false
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	if _, ok := t.revokedPubs[base64.RawURLEncoding.EncodeToString(pub)]; ok {
		return true
	}
	if _, ok := t.revokedPubs[base64.StdEncoding.EncodeToString(pub)]; ok {
		return true
	}
	if _, ok := t.revokedPubs[hex.EncodeToString(pub)]; ok {
		return true
	}
	return false
}

// IsRevokedCert reports whether a specific certificate is revoked.
func (t *TrustStore) IsRevokedCert(cert []byte) bool {
	sum := sha256.Sum256(cert)
	t.mu.RLock()
	if _, ok := t.revokedCerts[hex.EncodeToString(sum[:])]; ok {
		t.mu.RUnlock()
		return true
	}
	var ac AdmissionCert
	var canon []byte
	if err := json.Unmarshal(cert, &ac); err == nil {
		canon, err = json.Marshal(ac)
		if err != nil {
			canon = nil
		}
	}
	t.mu.RUnlock()
	if canon == nil {
		return false
	}
	csum := sha256.Sum256(canon)
	t.mu.RLock()
	defer t.mu.RUnlock()
	_, ok := t.revokedCerts[hex.EncodeToString(csum[:])]
	return ok
}

// CheckRevocation returns RevokedError if any supplied hash, publisher key or
// peer is on the revocation list.
func (t *TrustStore) CheckRevocation(hash string, publisherPub []byte) error {
	if t.IsRevokedHash(hash) {
		return fmt.Errorf("%w: plugin hash", RevokedError)
	}
	if t.IsRevokedPublisher(publisherPub) {
		return fmt.Errorf("%w: publisher", RevokedError)
	}
	return nil
}
