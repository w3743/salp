package identity

import (
	"context"
	"crypto/ed25519"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/w3743/salp/pkg/sealer"
)

const identityLabel = "identity/node"

// NodeIdentity is the long-term local node identity: Ed25519 signing key plus
// hybrid KEM key material (ML-KEM-768 + X25519 public values are carried in
// KEMPubKey / KEMPrivKey). Private keys never leave this process unsealed.
type NodeIdentity struct {
	PeerID        string `json:"peer_id"`
	SignPublic    string `json:"sign_public"`
	SignPrivate   string `json:"sign_private"`
	KEMPublic     string `json:"kem_public"`
	KEMPrivate    string `json:"kem_private"`
	X25519Public  string `json:"x25519_public,omitempty"`
	X25519Private string `json:"x25519_private,omitempty"`
}

type identityWire struct {
	PeerID        string `json:"peer_id"`
	SignPublic    string `json:"sign_public"`
	SignPrivate   string `json:"sign_private"`
	KEMPublic     string `json:"kem_public"`
	KEMPrivate    string `json:"kem_private"`
	X25519Public  string `json:"x25519_public,omitempty"`
	X25519Private string `json:"x25519_private,omitempty"`
}

// PeerIDFromPublic derives the stable peer identifier from an Ed25519 key.
func PeerIDFromPublic(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:16])
}

// PublicKey returns the Ed25519 public key.
func (n *NodeIdentity) PublicKey() (ed25519.PublicKey, error) {
	if n == nil {
		return nil, errors.New("identity: nil identity")
	}
	raw, err := base64.RawURLEncoding.DecodeString(n.SignPublic)
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return nil, errors.New("identity: invalid public key")
	}
	return ed25519.PublicKey(raw), nil
}

// PrivateKey returns the Ed25519 private key.
func (n *NodeIdentity) PrivateKey() (ed25519.PrivateKey, error) {
	if n == nil {
		return nil, errors.New("identity: nil identity")
	}
	raw, err := base64.RawURLEncoding.DecodeString(n.SignPrivate)
	if err != nil || len(raw) != ed25519.PrivateKeySize {
		return nil, errors.New("identity: invalid private key")
	}
	return ed25519.PrivateKey(raw), nil
}

// GenerateNodeIdentity creates a fresh Ed25519 + ML-KEM-768 + X25519 identity.
func GenerateNodeIdentity() (*NodeIdentity, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, err
	}
	xpriv, err := generateX25519()
	if err != nil {
		return nil, err
	}
	return &NodeIdentity{
		PeerID:        PeerIDFromPublic(pub),
		SignPublic:    base64.RawURLEncoding.EncodeToString(pub),
		SignPrivate:   base64.RawURLEncoding.EncodeToString(priv),
		KEMPublic:     base64.RawURLEncoding.EncodeToString(dk.EncapsulationKey().Bytes()),
		KEMPrivate:    base64.RawURLEncoding.EncodeToString(dk.Bytes()),
		X25519Public:  base64.RawURLEncoding.EncodeToString(xpriv.pub),
		X25519Private: base64.RawURLEncoding.EncodeToString(xpriv.priv),
	}, nil
}

func marshalIdentity(n *NodeIdentity) ([]byte, error) {
	return json.Marshal(identityWire{
		PeerID:        n.PeerID,
		SignPublic:    n.SignPublic,
		SignPrivate:   n.SignPrivate,
		KEMPublic:     n.KEMPublic,
		KEMPrivate:    n.KEMPrivate,
		X25519Public:  n.X25519Public,
		X25519Private: n.X25519Private,
	})
}

func parseIdentity(raw []byte) (*NodeIdentity, error) {
	var w identityWire
	if err := json.Unmarshal(raw, &w); err != nil {
		return nil, fmt.Errorf("identity: decode: %w", err)
	}
	n := &NodeIdentity{
		PeerID:        w.PeerID,
		SignPublic:    w.SignPublic,
		SignPrivate:   w.SignPrivate,
		KEMPublic:     w.KEMPublic,
		KEMPrivate:    w.KEMPrivate,
		X25519Public:  w.X25519Public,
		X25519Private: w.X25519Private,
	}
	pub, err := n.PublicKey()
	if err != nil {
		return nil, err
	}
	if n.PeerID == "" || n.PeerID != PeerIDFromPublic(pub) {
		return nil, errors.New("identity: peer id does not match public key")
	}
	if _, err := n.PrivateKey(); err != nil {
		return nil, err
	}
	return n, nil
}

// LoadOrInitIdentity loads the sealed identity from dir, or generates and
// atomically persists a new one if none exists.
func LoadOrInitIdentity(s sealer.Sealer, dir string) (*NodeIdentity, error) {
	if s == nil {
		return nil, errors.New("identity: nil sealer")
	}
	if dir == "" {
		return nil, errors.New("identity: empty directory")
	}
	path := filepath.Join(dir, "identity.sealed")
	ciphertext, err := os.ReadFile(path)
	if err == nil {
		plain, err := s.Unseal(context.Background(), identityLabel, ciphertext)
		if err != nil {
			return nil, fmt.Errorf("identity: unseal: %w", err)
		}
		return parseIdentity(plain)
	}
	if !os.IsNotExist(err) {
		return nil, err
	}
	ident, err := GenerateNodeIdentity()
	if err != nil {
		return nil, err
	}
	plain, err := marshalIdentity(ident)
	if err != nil {
		return nil, err
	}
	if err := sealer.AtomicWriteSealedFile(context.Background(), s, path, identityLabel, plain, 0o600); err != nil {
		return nil, err
	}
	return ident, nil
}

func generateX25519() (struct{ pub, priv []byte }, error) {
	var out struct{ pub, priv []byte }
	pub, priv, err := x25519Generate()
	if err != nil {
		return out, err
	}
	out.pub, out.priv = pub, priv
	return out, nil
}

// KEMEncapsulationKey returns the decoded ML-KEM-768 public key.
func (n *NodeIdentity) KEMEncapsulationKey() (*mlkem.EncapsulationKey768, error) {
	raw, err := base64.RawURLEncoding.DecodeString(n.KEMPublic)
	if err != nil {
		return nil, errors.New("identity: invalid KEM public key")
	}
	return mlkem.NewEncapsulationKey768(raw)
}

// KEMDecapsulationKey returns the decoded ML-KEM-768 private key.
func (n *NodeIdentity) KEMDecapsulationKey() (*mlkem.DecapsulationKey768, error) {
	raw, err := base64.RawURLEncoding.DecodeString(n.KEMPrivate)
	if err != nil {
		return nil, errors.New("identity: invalid KEM private key")
	}
	return mlkem.NewDecapsulationKey768(raw)
}
