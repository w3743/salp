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
	seenHashes   map[string]struct{}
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
	if _, ok := g.seenHashes[hash]; ok {
		return fmt.Errorf("%w: duplicate artifact hash", ErrReplay)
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
	g.seenHashes[hash] = struct{}{}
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
	g.publishTimes[pubKey] = append(g.publishTimes[pubKey], now)
	g.seenNonces[nonceKey] = struct{}{}
	g.seenHashes[hash] = struct{}{}
}

// CommunityPluginIndex is the in-memory, gossip-synchronised community index.
type CommunityPluginIndex struct {
	mu      sync.RWMutex
	guard   *CommunityGuard
	entries map[string]*pb.CommunityIndexEntry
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
