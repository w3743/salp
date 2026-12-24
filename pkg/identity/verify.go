package identity

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"time"
)

const clockSkew = 5 * time.Minute

// IssueAdmissionCert signs a new AdmissionCert for subjectPub with the
// issuer's Ed25519 root key.
func IssueAdmissionCert(cert AdmissionCert, issuerPriv ed25519.PrivateKey) ([]byte, error) {
	if len(issuerPriv) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("%w: invalid issuer private key", ErrInvalidCertificate)
	}
	if cert.Version == 0 {
		cert.Version = AdmissionCertVersion
	}
	if cert.NetworkID == "" {
		cert.NetworkID = DefaultNetworkID
	}
	if cert.IssuerPubKey == "" {
		cert.IssuerPubKey = base64.RawURLEncoding.EncodeToString(issuerPriv.Public().(ed25519.PublicKey))
	}
	if cert.PeerID == "" {
		raw, err := base64.RawURLEncoding.DecodeString(cert.SubjectPubKey)
		if err != nil || len(raw) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("%w: invalid subject public key", ErrInvalidCertificate)
		}
		cert.PeerID = PeerIDFromPublic(ed25519.PublicKey(raw))
	}
	canonical, err := canonicalCertBytes(cert)
	if err != nil {
		return nil, err
	}
	cert.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(issuerPriv, canonical))
	return json.Marshal(cert)
}

// VerifyAdmissionCert validates an AdmissionCert against the offline root
// public key and the supplied current time. It checks version, structure,
// issuer binding, signature, validity window and subject key binding.
func VerifyAdmissionCert(certBytes []byte, rootPub []byte, now time.Time) (*AdmissionClaims, error) {
	var cert AdmissionCert
	if err := json.Unmarshal(certBytes, &cert); err != nil {
		return nil, certErr("decode: %v", err)
	}
	if cert.Version != AdmissionCertVersion {
		return nil, fmt.Errorf("%w: version %d", UnknownCriticalFieldError, cert.Version)
	}
	if cert.NetworkID == "" || cert.SubjectPubKey == "" || cert.Signature == "" {
		return nil, certErr("missing required field")
	}
	if cert.IssuerPubKey == "" {
		return nil, certErr("missing issuer public key")
	}
	subjectRaw, err := base64.RawURLEncoding.DecodeString(cert.SubjectPubKey)
	if err != nil || len(subjectRaw) != ed25519.PublicKeySize {
		return nil, certErr("invalid subject public key")
	}
	subjectPub := ed25519.PublicKey(subjectRaw)
	// SALP-L5: an empty peer_id is derived from the subject key (spec rule 5
	// stays enforced); a populated mismatch is still rejected.
	peerID := cert.PeerID
	if peerID == "" {
		peerID = PeerIDFromPublic(subjectPub)
	} else if peerID != PeerIDFromPublic(subjectPub) {
		return nil, certErr("peer id does not match subject public key")
	}
	issuerRaw, err := base64.RawURLEncoding.DecodeString(cert.IssuerPubKey)
	if err != nil || len(issuerRaw) != ed25519.PublicKeySize {
		return nil, certErr("invalid issuer public key")
	}
	issuerPub := ed25519.PublicKey(issuerRaw)
	// SALP-L5: a supplied root of the wrong length is an error, not a silent
	// skip of anchoring; nil keeps the self-signed verification semantics.
	if len(rootPub) != 0 && len(rootPub) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("%w: invalid trusted root length %d", SignatureError, len(rootPub))
	}
	if len(rootPub) == ed25519.PublicKeySize && !issuerPub.Equal(ed25519.PublicKey(rootPub)) {
		return nil, fmt.Errorf("%w: issuer is not the trusted root", SignatureError)
	}
	sig, err := base64.RawURLEncoding.DecodeString(cert.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return nil, certErr("invalid signature encoding")
	}
	canonical, err := canonicalCertBytes(cert)
	if err != nil {
		return nil, err
	}
	if !ed25519.Verify(issuerPub, canonical, sig) {
		return nil, SignatureError
	}
	issued := time.Unix(cert.IssuedAt, 0)
	expires := time.Unix(cert.ExpiresAt, 0)
	if now.IsZero() {
		now = time.Now()
	}
	if now.After(expires) || now.Before(issued.Add(-clockSkew)) {
		return nil, ExpiredError
	}
	if !expires.After(issued) {
		return nil, certErr("expiry not after issue time")
	}
	var kem []byte
	if cert.KEMPubKey != "" {
		kem, err = base64.RawURLEncoding.DecodeString(cert.KEMPubKey)
		if err != nil {
			return nil, certErr("invalid KEM public key")
		}
	}
	return &AdmissionClaims{
		Version:       cert.Version,
		NetworkID:     cert.NetworkID,
		PeerID:        peerID,
		SubjectPubKey: subjectPub,
		KEMPubKey:     kem,
		IssuedAt:      issued,
		ExpiresAt:     expires,
		IssuerPubKey:  issuerPub,
	}, nil
}
