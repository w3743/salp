// Package updater implements signed official update indexes and the
// community plugin index with anti-abuse validation.
package updater

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/w3743/salp/pkg/identity"
	"github.com/w3743/salp/pkg/pluginhost"
	"github.com/w3743/salp/pkg/pluginhost/pb"
)

// ErrInvalidIndex indicates a malformed or unauthenticated index entry.
var ErrInvalidIndex = errors.New("updater: invalid index")

// ErrReplay indicates a replayed nonce or duplicate hash.
var ErrReplay = errors.New("updater: replay detected")

type canonicalOfficialIndex struct {
	CoreVersion    string   `json:"core_version"`
	CoreSequence   uint64   `json:"core_sequence"`
	Plugins        []string `json:"plugins"`
	RevokedHashes  []string `json:"revoked_plugin_hashes"`
	RevokedPubkeys []string `json:"revoked_pubkeys"`
	TimestampUni   int64    `json:"timestamp_unix"`
	Sequence       uint64   `json:"sequence"`
}

// CanonicalOfficialIndexBytes returns the signed payload of an official index.
func CanonicalOfficialIndexBytes(e *pb.OfficialIndexEntry) ([]byte, error) {
	if e == nil {
		return nil, fmt.Errorf("%w: nil entry", ErrInvalidIndex)
	}
	plugins := make([]string, 0, len(e.GetPlugins()))
	for _, m := range e.GetPlugins() {
		raw, err := pluginhost.CanonicalManifestBytes(m)
		if err != nil {
			return nil, err
		}
		plugins = append(plugins, string(raw))
	}
	revokedPub := make([]string, 0, len(e.GetRevokedPubkeys()))
	for _, p := range e.GetRevokedPubkeys() {
		revokedPub = append(revokedPub, string(p))
	}
	return json.Marshal(canonicalOfficialIndex{
		CoreVersion:    e.GetCoreVersion(),
		CoreSequence:   e.GetCoreSequence(),
		Plugins:        plugins,
		RevokedHashes:  append([]string(nil), e.GetRevokedPluginHashes()...),
		RevokedPubkeys: revokedPub,
		TimestampUni:   e.GetTimestampUnix(),
		Sequence:       e.GetSequence(),
	})
}

// SignOfficialIndex sets RootSignature from the first root and appends
// cosignatures for the remaining roots.
func SignOfficialIndex(e *pb.OfficialIndexEntry, rootPrivs ...ed25519.PrivateKey) error {
	payload, err := CanonicalOfficialIndexBytes(e)
	if err != nil {
		return err
	}
	if len(rootPrivs) == 0 {
		return errors.New("updater: no signing keys")
	}
	e.RootSignature = ed25519.Sign(rootPrivs[0], payload)
	e.Cosignatures = nil
	for _, priv := range rootPrivs[1:] {
		e.Cosignatures = append(e.Cosignatures, ed25519.Sign(priv, payload))
	}
	return nil
}

// VerifyOfficialIndex verifies that an official index is signed by at least a
// 2/3 threshold of the trusted offline roots.
func VerifyOfficialIndex(e *pb.OfficialIndexEntry, trust *identity.TrustStore, now time.Time) error {
	return verifyOfficialIndexCore(e, trust, now, true)
}

func verifyOfficialIndexCore(e *pb.OfficialIndexEntry, trust *identity.TrustStore, now time.Time, window bool) error {
	if e == nil || trust == nil {
		return fmt.Errorf("%w: nil entry or trust store", ErrInvalidIndex)
	}
	roots := trust.Roots()
	if len(roots) == 0 {
		return fmt.Errorf("%w: no trusted roots", ErrInvalidIndex)
	}
	payload, err := CanonicalOfficialIndexBytes(e)
	if err != nil {
		return err
	}
	sigs := make([][]byte, 0, 1+len(e.GetCosignatures()))
	if len(e.GetRootSignature()) > 0 {
		sigs = append(sigs, e.GetRootSignature())
	}
	sigs = append(sigs, e.GetCosignatures()...)
	valid := 0
	for _, root := range roots {
		for _, sig := range sigs {
			if len(sig) == ed25519.SignatureSize && ed25519.Verify(root, payload, sig) {
				valid++
				break
			}
		}
	}
	threshold := (2*len(roots) + 2) / 3
	if threshold < 1 {
		threshold = 1
	}
	if valid < threshold {
		return fmt.Errorf("%w: %d of %d root signatures, need %d", ErrInvalidIndex, valid, len(roots), threshold)
	}
	if window && e.GetTimestampUnix() != 0 {
		ts := time.Unix(e.GetTimestampUnix(), 0)
		if now.IsZero() {
			now = time.Now()
		}
		if !officialTimestampWithinWindow(ts, now) {
			return fmt.Errorf("%w: timestamp outside accepted window", ErrInvalidIndex)
		}
	}
	return nil
}

// officialTimestampWithinWindow reports whether ts falls inside the
// accepted freshness window around now (SALP-L32 window helper).
func officialTimestampWithinWindow(ts, now time.Time) bool {
	return !ts.After(now.Add(24*time.Hour)) && !ts.Before(now.Add(-365*24*time.Hour))
}

// VerifyOfficialIndexPersisted verifies the signature and structure of a
// persisted official index without the freshness window: a root key that
// stopped publishing for a year must not make the node fail to start
// (SALP-L32). Staleness is reported separately via OfficialIndexStore.Stale.
func VerifyOfficialIndexPersisted(e *pb.OfficialIndexEntry, trust *identity.TrustStore, now time.Time) error {
	return verifyOfficialIndexCore(e, trust, now, false)
}

// ApplyOfficialRevocations copies an official index's emergency revocation
// lists into the trust store.
func ApplyOfficialRevocations(e *pb.OfficialIndexEntry, trust *identity.TrustStore) {
	if e == nil || trust == nil {
		return
	}
	for _, h := range e.GetRevokedPluginHashes() {
		trust.RevokeHash(h)
	}
	for _, p := range e.GetRevokedPubkeys() {
		trust.RevokePublisher(encodeKey(p))
	}
}

func encodeKey(raw []byte) string {
	// identity.TrustStore accepts raw base64 strings for revocations; store the
	// canonical raw-url base64 form.
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	_ = alphabet
	return base64RawURL(raw)
}
