package updater

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/w3743/salp/pkg/identity"
	"github.com/w3743/salp/pkg/transport"
)

// PublisherRevocation is a publisher-signed self-revocation record for a
// specific plugin version/artifact. It is broadcast network-wide so online
// nodes stop and purge the revoked plugin.
type PublisherRevocation struct {
	PluginID        string `json:"plugin_id"`
	Version         string `json:"version"`
	ArtifactSHA256  string `json:"artifact_sha256"`
	PublisherPubkey []byte `json:"publisher_pubkey"`
	// OriginalPublisherPubkey names the publisher that shipped the revoked
	// artifact; a different signer is only accepted with a root co-signature
	// (SALP-L29). Empty keeps the legacy single-publisher semantics.
	OriginalPublisherPubkey []byte `json:"original_publisher_pubkey,omitempty"`
	AdmissionCert           []byte `json:"admission_cert"`
	Nonce                   []byte `json:"nonce"`
	TimestampUnix           int64  `json:"timestamp_unix"`
	Signature               []byte `json:"signature"`
	// RootSignature is an optional official-root co-signature over the same
	// canonical bytes; required for cross-publisher revocations.
	RootSignature []byte `json:"root_signature,omitempty"`
}

type canonicalPublisherRevocation struct {
	PluginID                string `json:"plugin_id"`
	Version                 string `json:"version"`
	ArtifactSHA256          string `json:"artifact_sha256"`
	PublisherPubkey         []byte `json:"publisher_pubkey"`
	OriginalPublisherPubkey []byte `json:"original_publisher_pubkey,omitempty"`
	AdmissionCert           []byte `json:"admission_cert"`
	Nonce                   []byte `json:"nonce"`
	TimestampUnix           int64  `json:"timestamp_unix"`
}

func canonicalRevocationBytes(rec *PublisherRevocation) ([]byte, error) {
	if rec == nil {
		return nil, errors.New("updater: nil revocation record")
	}
	return json.Marshal(canonicalPublisherRevocation{
		PluginID: rec.PluginID, Version: rec.Version, ArtifactSHA256: rec.ArtifactSHA256,
		PublisherPubkey: rec.PublisherPubkey, AdmissionCert: rec.AdmissionCert,
		Nonce: rec.Nonce, TimestampUnix: rec.TimestampUnix,
		OriginalPublisherPubkey: rec.OriginalPublisherPubkey,
	})
}

// SignPublisherRevocation signs rec with the publisher's Ed25519 key.
func SignPublisherRevocation(rec *PublisherRevocation, priv ed25519.PrivateKey) error {
	if len(priv) != ed25519.PrivateKeySize {
		return errors.New("updater: invalid publisher signing key")
	}
	payload, err := canonicalRevocationBytes(rec)
	if err != nil {
		return err
	}
	rec.Signature = ed25519.Sign(priv, payload)
	return nil
}

// VerifyPublisherRevocation verifies the publisher AdmissionCert, signature,
// artifact hash shape and timestamp window of a revocation record.
func VerifyPublisherRevocation(rec *PublisherRevocation, trust *identity.TrustStore, now time.Time) error {
	if rec == nil || trust == nil {
		return fmt.Errorf("%w: nil record or trust store", ErrInvalidIndex)
	}
	if now.IsZero() {
		now = time.Now()
	}
	if rec.PluginID == "" || rec.Version == "" || len(rec.AdmissionCert) == 0 || len(rec.Signature) == 0 {
		return fmt.Errorf("%w: incomplete revocation record", ErrInvalidIndex)
	}
	hash := strings.ToLower(strings.TrimSpace(rec.ArtifactSHA256))
	if !ValidChunkHash(hash) {
		return fmt.Errorf("%w: invalid artifact hash", ErrInvalidIndex)
	}
	if len(rec.PublisherPubkey) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: invalid publisher key", ErrInvalidIndex)
	}
	var verified *identity.AdmissionClaims
	var lastErr error
	for _, root := range trust.Roots() {
		claims, err := identity.VerifyAdmissionCert(rec.AdmissionCert, root, now)
		if err == nil {
			verified = claims
			break
		}
		lastErr = err
	}
	if verified == nil {
		if lastErr == nil {
			lastErr = errors.New("no trusted roots")
		}
		return fmt.Errorf("%w: admission cert: %v", ErrInvalidIndex, lastErr)
	}
	if !verified.SubjectPubKey.Equal(ed25519.PublicKey(rec.PublisherPubkey)) {
		return fmt.Errorf("%w: admission cert subject mismatch", ErrInvalidIndex)
	}
	payload, err := canonicalRevocationBytes(rec)
	if err != nil {
		return err
	}
	if len(rec.Signature) != ed25519.SignatureSize || !ed25519.Verify(ed25519.PublicKey(rec.PublisherPubkey), payload, rec.Signature) {
		return fmt.Errorf("%w: revocation signature", ErrInvalidIndex)
	}
	// SALP-L29: a revocation signed by a key other than the original publisher
	// is only accepted with an official-root co-signature over the same
	// canonical bytes; the local community index can supply the original
	// publisher as a third lookup path where present.
	if len(rec.OriginalPublisherPubkey) > 0 && !bytes.Equal(rec.OriginalPublisherPubkey, rec.PublisherPubkey) {
		coSigned := false
		for _, root := range trust.Roots() {
			if len(rec.RootSignature) == ed25519.SignatureSize && ed25519.Verify(root, payload, rec.RootSignature) {
				coSigned = true
				break
			}
		}
		if !coSigned {
			return fmt.Errorf("%w: cross-publisher revocation requires root co-signature", ErrInvalidIndex)
		}
	}
	ts := time.Unix(rec.TimestampUnix, 0)
	if ts.After(now.Add(24*time.Hour)) || ts.Before(now.Add(-365*24*time.Hour)) {
		return fmt.Errorf("%w: revocation timestamp outside window", ErrInvalidIndex)
	}
	return nil
}

// RevocationStore persists verified publisher revocations and applies their
// artifact hashes to the trust store.
type RevocationStore struct {
	mu      sync.Mutex
	path    string
	trust   *identity.TrustStore
	records map[string]*PublisherRevocation
	order   []string
	// originalPublisherLookup supplies the publisher that shipped an artifact
	// from the local community index when a record does not declare it
	// (SALP-L29 point 2); nil when no community index is present.
	originalPublisherLookup func(pluginID, hash string) ([]byte, bool)
}

// SetOriginalPublisherLookup wires the community-index publisher lookup used
// to enforce the cross-publisher rule on legacy records.
func (s *RevocationStore) SetOriginalPublisherLookup(fn func(pluginID, hash string) ([]byte, bool)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.originalPublisherLookup = fn
}

// RevocationProtocolID is the gossip stream protocol used to broadcast
// publisher-signed plugin revocations between nodes.
const RevocationProtocolID = "/salp/plugin-revocations/1.0"

// HandleGossipStream reads newline-delimited revocation records until an empty
// line, verifies/merges them, and replies with the local revocation set.
func (s *RevocationStore) HandleGossipStream(ctx context.Context, stream transport.Stream) error {
	if stream == nil {
		return errors.New("updater: nil revocation stream")
	}
	r := bufio.NewReaderSize(io.LimitReader(stream, 4<<20), 4096)
	for {
		line, err := r.ReadBytes('\n')
		if len(line) > 0 {
			trimmed := trimLine(line)
			if len(trimmed) == 0 {
				break
			}
			rec := &PublisherRevocation{}
			if jerr := json.Unmarshal(trimmed, rec); jerr == nil {
				if aerr := s.Add(rec, time.Now()); aerr != nil && !errors.Is(aerr, ErrReplay) {
					// Invalid records are ignored; the connection continues.
				}
			}
		}
		if err != nil {
			break
		}
	}
	return s.writeGossip(stream)
}

// SyncWithPeer exchanges revocation sets with peerID and returns the number of
// newly recorded revocations.
func (s *RevocationStore) SyncWithPeer(ctx context.Context, mux transport.StreamMux, peerID string) (int, error) {
	if mux == nil || peerID == "" {
		return 0, errors.New("updater: mux and peerID required")
	}
	stream, err := mux.OpenStream(ctx, peerID, RevocationProtocolID)
	if err != nil {
		return 0, err
	}
	defer stream.Close()
	if err := s.writeGossip(stream); err != nil {
		return 0, err
	}
	before := len(s.List())
	r := bufio.NewReaderSize(io.LimitReader(stream, 4<<20), 4096)
	for {
		line, rerr := r.ReadBytes('\n')
		if len(line) > 0 {
			trimmed := trimLine(line)
			if len(trimmed) == 0 {
				break
			}
			rec := &PublisherRevocation{}
			if jerr := json.Unmarshal(trimmed, rec); jerr == nil {
				_ = s.Add(rec, time.Now())
			}
		}
		if rerr != nil {
			break
		}
	}
	return len(s.List()) - before, nil
}

func (s *RevocationStore) writeGossip(w io.Writer) error {
	for _, rec := range s.List() {
		raw, err := json.Marshal(rec)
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

// OpenRevocationStore opens or creates a persistent revocation store.
func OpenRevocationStore(dir string, trust *identity.TrustStore) (*RevocationStore, error) {
	if trust == nil {
		return nil, errors.New("updater: nil trust store")
	}
	s := &RevocationStore{trust: trust, records: make(map[string]*PublisherRevocation)}
	if dir == "" {
		return s, nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	s.path = filepath.Join(dir, "plugin-revocations.json")
	raw, err := os.ReadFile(s.path)
	if err != nil {
		if os.IsNotExist(err) {
			return s, nil
		}
		return nil, err
	}
	var list []*PublisherRevocation
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, fmt.Errorf("updater: decode revocations: %w", err)
	}
	for _, rec := range list {
		if rec == nil {
			continue
		}
		key := revocationKey(rec)
		s.records[key] = rec
		s.order = append(s.order, key)
		trust.RevokeHash(rec.ArtifactSHA256)
	}
	return s, nil
}

func revocationKey(rec *PublisherRevocation) string {
	return strings.ToLower(strings.TrimSpace(rec.ArtifactSHA256))
}

// Add verifies and records a publisher revocation, rejecting duplicates and
// applies the revoked hash to the trust store.
func (s *RevocationStore) Add(rec *PublisherRevocation, now time.Time) error {
	if err := VerifyPublisherRevocation(rec, s.trust, now); err != nil {
		return err
	}
	rec.ArtifactSHA256 = strings.ToLower(strings.TrimSpace(rec.ArtifactSHA256))
	// SALP-L29 point 2: the local community index supplies the original
	// publisher for records that do not declare it; a signer other than that
	// publisher still requires the official-root co-signature.
	if s.originalPublisherLookup != nil {
		// SALP-L29 follow-up: the local index is authoritative when it holds
		// an entry, so a false self-claim (OriginalPublisherPubkey = self
		// while the index names another publisher) is caught; the declared
		// value only fills gaps the index does not cover.
		orig := rec.OriginalPublisherPubkey
		if looked, ok := s.originalPublisherLookup(rec.PluginID, rec.ArtifactSHA256); ok && len(looked) > 0 {
			orig = looked
		}
		if len(orig) > 0 && !bytes.Equal(orig, rec.PublisherPubkey) {
			cosigned := false
			payload, cerr := canonicalRevocationBytes(rec)
			if cerr == nil {
				for _, root := range s.trust.Roots() {
					if len(rec.RootSignature) == ed25519.SignatureSize && ed25519.Verify(root, payload, rec.RootSignature) {
						cosigned = true
						break
					}
				}
			}
			if !cosigned {
				return fmt.Errorf("%w: cross-publisher revocation requires root co-signature", ErrInvalidIndex)
			}
		}
	}
	key := revocationKey(rec)
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.records[key]; exists {
		return fmt.Errorf("%w: duplicate revocation", ErrReplay)
	}
	s.records[key] = rec
	s.order = append(s.order, key)
	s.trust.RevokeHash(rec.ArtifactSHA256)
	// SALP-L8: the record also carries the admission cert and publisher key;
	// feed the cert-fingerprint and peer-key revocation classes into the
	// trust store so all four classes of the revocation model get a
	// production fill path.
	if len(rec.AdmissionCert) > 0 {
		s.trust.RevokeCert(rec.AdmissionCert)
		var ac identity.AdmissionCert
		if err := json.Unmarshal(rec.AdmissionCert, &ac); err == nil {
			if ac.PeerID != "" {
				s.trust.RevokePeer(ac.PeerID)
			}
			if ac.SubjectPubKey != "" {
				s.trust.RevokePeer(ac.SubjectPubKey)
			}
		}
	}
	if len(rec.PublisherPubkey) > 0 {
		s.trust.RevokePeer(base64.RawURLEncoding.EncodeToString(rec.PublisherPubkey))
	}
	return s.persistLocked()
}

// List returns recorded revocations in insertion order.
func (s *RevocationStore) List() []*PublisherRevocation {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.listLocked()
}

func (s *RevocationStore) listLocked() []*PublisherRevocation {
	out := make([]*PublisherRevocation, 0, len(s.order))
	for _, k := range s.order {
		if rec := s.records[k]; rec != nil {
			out = append(out, rec)
		}
	}
	return out
}

func (s *RevocationStore) persistLocked() error {
	if s.path == "" {
		return nil
	}
	data, err := json.Marshal(s.listLocked())
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(s.path), ".revocations-*")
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
