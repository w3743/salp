package updater

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/w3743/salp/pkg/identity"
	"github.com/w3743/salp/pkg/pluginhost"
	"github.com/w3743/salp/pkg/pluginhost/pb"
)

func base64RawURL(raw []byte) string { return base64.RawURLEncoding.EncodeToString(raw) }

type canonicalCommunityEntry struct {
	Manifest      string   `json:"manifest"`
	ChunkHashes   []string `json:"chunk_hashes"`
	PublishedAt   int64    `json:"published_at_unix"`
	AdmissionCert string   `json:"admission_cert"`
	Nonce         string   `json:"nonce"`
}

// CanonicalCommunityEntryBytes returns the signed payload of a community
// index entry.
func CanonicalCommunityEntryBytes(e *pb.CommunityIndexEntry) ([]byte, error) {
	if e == nil {
		return nil, fmt.Errorf("%w: nil community entry", ErrInvalidIndex)
	}
	manifest, err := pluginhost.CanonicalManifestBytes(e.GetManifest())
	if err != nil {
		return nil, err
	}
	return json.Marshal(canonicalCommunityEntry{
		Manifest:      string(manifest),
		ChunkHashes:   append([]string(nil), e.GetChunkHashes()...),
		PublishedAt:   e.GetPublishedAtUnix(),
		AdmissionCert: base64.RawURLEncoding.EncodeToString(e.GetAdmissionCert()),
		Nonce:         base64.RawURLEncoding.EncodeToString(e.GetNonce()),
	})
}

// SignCommunityEntry sets publisher_sig (and, if unset, manifest publisher_sig
// and publisher key) using the publisher's identity private key.
func SignCommunityEntry(e *pb.CommunityIndexEntry, publisherPriv ed25519.PrivateKey, publisherPub ed25519.PublicKey) error {
	if e == nil || e.Manifest == nil {
		return fmt.Errorf("%w: nil entry or manifest", ErrInvalidIndex)
	}
	if len(e.Manifest.PublisherPubkey) == 0 && len(publisherPub) > 0 {
		e.Manifest.PublisherPubkey = publisherPub
	}
	payload, err := CanonicalCommunityEntryBytes(e)
	if err != nil {
		return err
	}
	e.PublisherSig = ed25519.Sign(publisherPriv, payload)
	return nil
}

// CommunityGuard validates community index entries and enforces anti-abuse
// limits.
type CommunityGuard struct {
	Trust              *identity.TrustStore
	MaxPublishesPerDay int
	MaxManifestBytes   int
	MaxChunkTotalBytes int64
	Now                func() time.Time

	mu           sync.Mutex
	publishTimes map[string][]time.Time
	seenNonces   map[string]struct{}
	// seenHashes is keyed per publisher (SALP-L30): the same artifact hash
	// under two publishers is a collision, not a duplicate.
	seenHashes map[string]struct{}
	// hashOwners maps an artifact hash to the publisher that first registered
	// it, so a later different publisher is rejected.
	hashOwners map[string]string
}

// CommunityLimits configures default anti-abuse limits.
type CommunityLimits struct {
	MaxPublishesPerDay int
	MaxManifestBytes   int
	MaxChunkTotalBytes int64
}

// NewCommunityGuard creates a guard bound to a trust store.
func NewCommunityGuard(trust *identity.TrustStore, limits CommunityLimits) *CommunityGuard {
	if limits.MaxPublishesPerDay <= 0 {
		limits.MaxPublishesPerDay = 10
	}
	if limits.MaxManifestBytes <= 0 {
		limits.MaxManifestBytes = 64 * 1024
	}
	if limits.MaxChunkTotalBytes <= 0 {
		limits.MaxChunkTotalBytes = 64 << 20
	}
	return &CommunityGuard{
		Trust:              trust,
		MaxPublishesPerDay: limits.MaxPublishesPerDay,
		MaxManifestBytes:   limits.MaxManifestBytes,
		MaxChunkTotalBytes: limits.MaxChunkTotalBytes,
		Now:                time.Now,
		publishTimes:       make(map[string][]time.Time),
		seenNonces:         make(map[string]struct{}),
		seenHashes:         make(map[string]struct{}),
		hashOwners:         make(map[string]string),
	}
}

// Validate checks a community entry without mutating guard state.
func (g *CommunityGuard) Validate(e *pb.CommunityIndexEntry, now time.Time) error {
	if g == nil || g.Trust == nil {
		return fmt.Errorf("%w: nil guard or trust store", ErrInvalidIndex)
	}
	if e == nil || e.Manifest == nil {
		return fmt.Errorf("%w: nil entry or manifest", ErrInvalidIndex)
	}
	m := e.Manifest
	if m.GetPluginId() == "" || m.GetVersion() == "" || len(m.GetProtocolIds()) == 0 || len(e.GetChunkHashes()) == 0 {
		return fmt.Errorf("%w: missing required fields", ErrInvalidIndex)
	}
	if proto.Size(m) > g.MaxManifestBytes {
		return fmt.Errorf("%w: manifest too large", ErrInvalidIndex)
	}
	var chunkTotal int64
	for _, h := range e.GetChunkHashes() {
		h = strings.ToLower(strings.TrimSpace(h))
		if len(h) != 64 {
			return fmt.Errorf("%w: invalid chunk hash", ErrInvalidIndex)
		}
		for _, c := range h {
			if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
				return fmt.Errorf("%w: invalid chunk hash", ErrInvalidIndex)
			}
		}
		chunkTotal += 1 << 20
	}
	if chunkTotal > g.MaxChunkTotalBytes {
		return fmt.Errorf("%w: chunk total exceeds limit", ErrInvalidIndex)
	}
	if len(m.GetPublisherPubkey()) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: invalid publisher key", ErrInvalidIndex)
	}
	// SALP-L31: the publish time is attacker-controlled; reject anything
	// outside a window around now instead of letting far-future stamps
	// stretch the daily rate-limit window.
	if pa := e.GetPublishedAtUnix(); pa != 0 {
		nowT := now
		if nowT.IsZero() {
			nowT = g.Now()
		}
		paT := time.Unix(pa, 0)
		if paT.After(nowT.Add(5*time.Minute)) || paT.Before(nowT.Add(-24*time.Hour)) {
			return fmt.Errorf("%w: published_at outside accepted window", ErrInvalidIndex)
		}
	}
	var verified *identity.AdmissionClaims
	var lastErr error
	for _, root := range g.Trust.Roots() {
		c, verr := identity.VerifyAdmissionCert(e.GetAdmissionCert(), root, now)
		if verr == nil {
			verified = c
			break
		}
		lastErr = verr
	}
	if verified == nil {
		if lastErr == nil {
			lastErr = errors.New("no trusted roots")
		}
		return fmt.Errorf("%w: publisher admission cert: %v", ErrInvalidIndex, lastErr)
	}
	if !verified.SubjectPubKey.Equal(ed25519.PublicKey(m.GetPublisherPubkey())) {
		return fmt.Errorf("%w: admission cert subject mismatch", ErrInvalidIndex)
	}
	if g.Trust.IsRevokedPeer(verified.PeerID, verified.SubjectPubKey) {
		return fmt.Errorf("%w: publisher revoked", ErrReplay)
	}
	// SALP-L30: the admission cert itself can be revoked independently of the
	// publisher peer and the artifact hash.
	if g.Trust.IsRevokedCert(e.GetAdmissionCert()) {
		return fmt.Errorf("%w: admission cert revoked", ErrReplay)
	}
	// SALP-L30: the manifest artifact hash must be present and well formed.
	if !ValidChunkHash(strings.ToLower(strings.TrimSpace(m.GetArtifactSha256()))) {
		return fmt.Errorf("%w: invalid artifact sha256", ErrInvalidIndex)
	}
	if err := g.Trust.CheckRevocation(m.GetArtifactSha256(), m.GetPublisherPubkey()); err != nil {
		return err
	}
	payload, err := CanonicalCommunityEntryBytes(e)
	if err != nil {
		return err
	}
	if len(e.GetPublisherSig()) != ed25519.SignatureSize || !ed25519.Verify(ed25519.PublicKey(m.GetPublisherPubkey()), payload, e.GetPublisherSig()) {
		return fmt.Errorf("%w: community entry signature", ErrInvalidIndex)
	}
	// Manifest's own publisher signature must also verify when present.
	if len(m.GetPublisherSig()) > 0 {
		mpayload, err := pluginhost.CanonicalManifestBytes(m)
		if err != nil {
			return err
		}
		if len(m.GetPublisherSig()) != ed25519.SignatureSize || !ed25519.Verify(ed25519.PublicKey(m.GetPublisherPubkey()), mpayload, m.GetPublisherSig()) {
			return fmt.Errorf("%w: manifest publisher signature", ErrInvalidIndex)
		}
	}
	return nil
}

// Add validates an entry and records it, enforcing rate limits, nonce
// uniqueness, duplicate artifact hash rejection and size limits.
func (g *CommunityGuard) Add(e *pb.CommunityIndexEntry, now time.Time) error {
	if now.IsZero() {
		now = g.Now()
	}
	if err := g.Validate(e, now); err != nil {
		return err
	}
	pubKey := base64RawURL(e.Manifest.GetPublisherPubkey())
	nonceKey := pubKey + ":" + base64RawURL(e.GetNonce())
	hash := strings.ToLower(e.Manifest.GetArtifactSha256())

	g.mu.Lock()
	defer g.mu.Unlock()
	if _, ok := g.seenNonces[nonceKey]; ok {
		return fmt.Errorf("%w: nonce replayed", ErrReplay)
	}
	hashKey := pubKey + ":" + hash
	if _, ok := g.seenHashes[hashKey]; ok {
		return fmt.Errorf("%w: duplicate artifact hash", ErrReplay)
	}
	// SALP-L30: the same hash under a different publisher is a collision;
	// reject rather than let first-seen-wins confuse provenance.
	if owner, ok := g.hashOwners[hash]; ok && owner != pubKey {
		tag := owner
		if len(tag) > 8 {
			tag = tag[:8]
		}
		return fmt.Errorf("%w: artifact hash collision with publisher %s", ErrReplay, tag)
	}
	times := g.publishTimes[pubKey]
	cutoff := now.Add(-24 * time.Hour)
	kept := times[:0]
	for _, t := range times {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	if len(kept) >= g.MaxPublishesPerDay {
		return fmt.Errorf("%w: publisher daily publish limit reached", ErrReplay)
	}
	g.publishTimes[pubKey] = append(kept, now)
	g.seenNonces[nonceKey] = struct{}{}
	g.seenHashes[hashKey] = struct{}{}
	g.hashOwners[hash] = pubKey
	return nil
}

// AcceptLoaded records an already-validated, persisted entry into the guard's
// replay/rate-limit state without re-running network validation. It is used
// when an index store is reopened from disk.
func (g *CommunityGuard) AcceptLoaded(e *pb.CommunityIndexEntry) {
	if g == nil || e == nil || e.Manifest == nil {
		return
	}
	now := g.Now()
	if e.GetPublishedAtUnix() != 0 {
		now = time.Unix(e.GetPublishedAtUnix(), 0)
	}
	pubKey := base64RawURL(e.Manifest.GetPublisherPubkey())
	nonceKey := pubKey + ":" + base64RawURL(e.GetNonce())
	hash := strings.ToLower(e.Manifest.GetArtifactSha256())
	g.mu.Lock()
	defer g.mu.Unlock()
	// SALP-L31: reloaded stamps are trimmed to the same 24h window as Add.
	cutoff := now.Add(-24 * time.Hour)
	kept := g.publishTimes[pubKey][:0]
	for _, t := range g.publishTimes[pubKey] {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	g.publishTimes[pubKey] = append(kept, now)
	g.seenNonces[nonceKey] = struct{}{}
	g.seenHashes[pubKey+":"+hash] = struct{}{}
	g.hashOwners[hash] = pubKey
}

// CommunityPluginIndex is the in-memory, gossip-synchronised community index.
type CommunityPluginIndex struct {
	mu      sync.RWMutex
	guard   *CommunityGuard
	entries map[string]*pb.CommunityIndexEntry
}

// PublisherOf returns the publisher key that shipped the given artifact hash
// for the plugin, from the locally held community index (SALP-L29 point 2).
func (i *CommunityPluginIndex) PublisherOf(pluginID, hash string) ([]byte, bool) {
	if i == nil {
		return nil, false
	}
	hash = strings.ToLower(strings.TrimSpace(hash))
	i.mu.RLock()
	defer i.mu.RUnlock()
	for _, e := range i.entries {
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

// NewCommunityPluginIndex creates an empty community index.
func NewCommunityPluginIndex(guard *CommunityGuard) *CommunityPluginIndex {
	return &CommunityPluginIndex{guard: guard, entries: make(map[string]*pb.CommunityIndexEntry)}
}

// Add validates and stores an entry, returning a rejection error when invalid.
func (i *CommunityPluginIndex) Add(e *pb.CommunityIndexEntry, now time.Time) error {
	if err := i.guard.Add(e, now); err != nil {
		return err
	}
	key := e.Manifest.GetPluginId() + "@" + e.Manifest.GetVersion()
	i.mu.Lock()
	i.entries[key] = e
	i.mu.Unlock()
	return nil
}

// List returns all stored community entries.
func (i *CommunityPluginIndex) List() []*pb.CommunityIndexEntry {
	i.mu.RLock()
	defer i.mu.RUnlock()
	out := make([]*pb.CommunityIndexEntry, 0, len(i.entries))
	for _, e := range i.entries {
		out = append(out, e)
	}
	return out
}

// Merge merges remote entries through the same validation path.
func (i *CommunityPluginIndex) Merge(entries []*pb.CommunityIndexEntry, now time.Time) []error {
	var errs []error
	for _, e := range entries {
		if err := i.Add(e, now); err != nil {
			errs = append(errs, err)
		}
	}
	return errs
}
