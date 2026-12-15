// Package identity manages the global Salp network identity, admission
// certificates, offline-root verification, short invite codes and join relay.
package identity

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

const (
	// DefaultNetworkID is the single global Salp network identifier. The
	// underlying network_secret is only a public segment entry, never a
	// security boundary.
	DefaultNetworkID = "salp-global"
	// AdmissionCertVersion is the current AdmissionCert encoding version.
	AdmissionCertVersion = 1
)

// AdmissionCert is a signed certificate authorising a node public key to join
// the global Salp network. Permission and namespace isolation are enforced in
// the application layer on top of this certificate.
type AdmissionCert struct {
	Version       int    `json:"v"`
	NetworkID     string `json:"network_id"`
	PeerID        string `json:"peer_id"`
	SubjectPubKey string `json:"subject_pubkey"`
	KEMPubKey     string `json:"kem_pubkey,omitempty"`
	IssuedAt      int64  `json:"issued_at"`
	ExpiresAt     int64  `json:"expires_at"`
	IssuerPubKey  string `json:"issuer_pubkey"`
	Signature     string `json:"signature"`
}

// AdmissionClaims is the verified, decoded content of an AdmissionCert.
type AdmissionClaims struct {
	Version       int
	NetworkID     string
	PeerID        string
	SubjectPubKey ed25519.PublicKey
	KEMPubKey     []byte
	IssuedAt      time.Time
	ExpiresAt     time.Time
	IssuerPubKey  ed25519.PublicKey
}

// canonicalAdmissionCert is the signed portion of AdmissionCert (everything
// except the signature).
type canonicalAdmissionCert struct {
	Version       int    `json:"v"`
	NetworkID     string `json:"network_id"`
	PeerID        string `json:"peer_id"`
	SubjectPubKey string `json:"subject_pubkey"`
	KEMPubKey     string `json:"kem_pubkey,omitempty"`
	IssuedAt      int64  `json:"issued_at"`
	ExpiresAt     int64  `json:"expires_at"`
	IssuerPubKey  string `json:"issuer_pubkey"`
}

func canonicalCertBytes(c AdmissionCert) ([]byte, error) {
	return json.Marshal(canonicalAdmissionCert{
		Version:       c.Version,
		NetworkID:     c.NetworkID,
		PeerID:        c.PeerID,
		SubjectPubKey: c.SubjectPubKey,
		KEMPubKey:     c.KEMPubKey,
		IssuedAt:      c.IssuedAt,
		ExpiresAt:     c.ExpiresAt,
		IssuerPubKey:  c.IssuerPubKey,
	})
}

// UnknownCriticalFieldError indicates the certificate uses an unsupported
// version.
var UnknownCriticalFieldError = errors.New("identity: unsupported admission cert version")

// ExpiredError indicates the certificate is outside its validity window.
var ExpiredError = errors.New("identity: admission cert expired or not yet valid")

// SignatureError indicates signature verification failed.
var SignatureError = errors.New("identity: invalid signature")

// RevokedError indicates a certificate, peer key, hash or publisher was revoked.
var RevokedError = errors.New("identity: revoked")

// ErrInvalidCertificate wraps structural certificate errors.
var ErrInvalidCertificate = errors.New("identity: invalid admission cert")

func certErr(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalidCertificate, fmt.Sprintf(format, args...))
}
