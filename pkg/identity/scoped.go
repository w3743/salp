package identity

import (
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/sha256"
	"errors"
)

// ScopedPublicKey returns a stable pseudonym for the given caller scope.
// The node's signing key and derived private key are not exported.
func (n *NodeIdentity) ScopedPublicKey(scope string) (ed25519.PublicKey, error) {
	if scope == "" {
		return nil, errors.New("identity: empty pseudonym scope")
	}
	priv, err := n.PrivateKey()
	if err != nil {
		return nil, err
	}
	seed, err := hkdf.Key(sha256.New, priv.Seed(), nil, "salp-scope-v1:"+scope, ed25519.SeedSize)
	if err != nil {
		return nil, err
	}
	defer clear(seed)
	return ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey), nil
}
