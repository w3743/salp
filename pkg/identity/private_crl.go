package identity

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"slices"
)

const (
	privateCRLDomain    = "salp/private-crl/1\x00"
	maxPrivateNetworkID = 128
	MaxPrivateCRLKeys   = 4096
	MaxPrivateCRLSize   = len(privateCRLDomain) + 1 + maxPrivateNetworkID + 8 + 2 + MaxPrivateCRLKeys*ed25519.PublicKeySize + ed25519.SignatureSize
)

// PrivateCRL is a complete, additive, network-specific revocation snapshot.
// Keys are canonical byte-sorted and unique. Sequence zero is an empty baseline.
type PrivateCRL struct {
	Sequence uint64
	Keys     [][ed25519.PublicKeySize]byte
}

func (c PrivateCRL) Contains(key [ed25519.PublicKeySize]byte) bool {
	_, ok := slices.BinarySearchFunc(c.Keys, key, compareCRLKeys)
	return ok
}

// Includes prevents dropping an earlier key even in a newly signed snapshot.
// V1 cannot safely prune keys: unexpired or reissued admissions can use them.
func (c PrivateCRL) Includes(previous PrivateCRL) bool {
	i := 0
	for _, k := range c.Keys {
		if i == len(previous.Keys) {
			return true
		}
		if k == previous.Keys[i] {
			i++
		}
	}
	return i == len(previous.Keys)
}

func compareCRLKeys(a, b [ed25519.PublicKeySize]byte) int { return bytes.Compare(a[:], b[:]) }

func SignPrivateCRL(network string, c PrivateCRL, issuer ed25519.PrivateKey) ([]byte, error) {
	if len(issuer) != ed25519.PrivateKeySize || !validPrivateCRL(network, c) {
		return nil, errors.New("identity: invalid private CRL")
	}
	keys := slices.Clone(c.Keys)
	slices.SortFunc(keys, compareCRLKeys)
	out := append([]byte(privateCRLDomain), byte(len(network)))
	out = append(out, network...)
	out = binary.BigEndian.AppendUint64(out, c.Sequence)
	out = binary.BigEndian.AppendUint16(out, uint16(len(keys)))
	for i, key := range keys {
		if i > 0 && key == keys[i-1] {
			return nil, errors.New("identity: duplicate CRL key")
		}
		out = append(out, key[:]...)
	}
	return append(out, ed25519.Sign(issuer, out)...), nil
}

func validPrivateCRL(network string, c PrivateCRL) bool {
	return len(network) > 0 && len(network) <= maxPrivateNetworkID &&
		len(c.Keys) <= MaxPrivateCRLKeys && ((c.Sequence == 0) == (len(c.Keys) == 0))
}

func VerifyPrivateCRL(raw []byte, network string, root ed25519.PublicKey) (PrivateCRL, error) {
	bad := errors.New("identity: invalid private CRL signature or encoding")
	prefix := append([]byte(privateCRLDomain), byte(len(network)))
	prefix = append(prefix, network...)
	if len(network) == 0 || len(network) > maxPrivateNetworkID || len(root) != ed25519.PublicKeySize ||
		len(raw) < len(prefix)+10+ed25519.SignatureSize || len(raw) > MaxPrivateCRLSize ||
		!bytes.HasPrefix(raw, prefix) {
		return PrivateCRL{}, bad
	}
	end := len(raw) - ed25519.SignatureSize
	body := raw[len(prefix):end]
	count := int(binary.BigEndian.Uint16(body[8:]))
	if count > MaxPrivateCRLKeys || len(body) != 10+count*ed25519.PublicKeySize || !ed25519.Verify(root, raw[:end], raw[end:]) {
		return PrivateCRL{}, bad
	}
	c := PrivateCRL{Sequence: binary.BigEndian.Uint64(body), Keys: make([][ed25519.PublicKeySize]byte, count)}
	for i, from := 0, body[10:]; i < count; i, from = i+1, from[ed25519.PublicKeySize:] {
		copy(c.Keys[i][:], from[:ed25519.PublicKeySize])
		if i > 0 && compareCRLKeys(c.Keys[i-1], c.Keys[i]) >= 0 {
			return PrivateCRL{}, bad
		}
	}
	if !validPrivateCRL(network, c) {
		return PrivateCRL{}, bad
	}
	return c, nil
}

// ApplyPrivateCRL adds every already authenticated key under a single trust
// lock, so concurrent handshakes cannot observe a partially applied snapshot.
// Call only after verifying the snapshot for this store's private realm.
func (t *TrustStore) ApplyPrivateCRL(c PrivateCRL) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, key := range c.Keys {
		t.revokedPeers[base64.RawURLEncoding.EncodeToString(key[:])] = struct{}{}
		t.revokedPeers[PeerIDFromPublic(key[:])] = struct{}{}
	}
}
