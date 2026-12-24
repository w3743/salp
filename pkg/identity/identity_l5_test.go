package identity

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"
)

func signAdmissionWith(t *testing.T, cert AdmissionCert, rootPriv ed25519.PrivateKey) []byte {
	t.Helper()
	canonical, err := canonicalCertBytes(cert)
	if err != nil {
		t.Fatal(err)
	}
	cert.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(rootPriv, canonical))
	raw, err := json.Marshal(cert)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestVerifyAdmissionCertEmptyPeerIDAndRootLength(t *testing.T) {
	rootPub, rootPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ident, err := GenerateNodeIdentity()
	if err != nil {
		t.Fatal(err)
	}
	subjectPub, _ := ident.PublicKey()
	now := time.Now()
	cert := AdmissionCert{
		Version:       AdmissionCertVersion,
		NetworkID:     DefaultNetworkID,
		PeerID:        "",
		SubjectPubKey: base64.RawURLEncoding.EncodeToString(subjectPub),
		IssuedAt:      now.Add(-time.Minute).Unix(),
		ExpiresAt:     now.Add(time.Hour).Unix(),
		IssuerPubKey:  base64.RawURLEncoding.EncodeToString(rootPub),
	}
	raw := signAdmissionWith(t, cert, rootPriv)
	claims, err := VerifyAdmissionCert(raw, rootPub, now)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if claims.PeerID != PeerIDFromPublic(subjectPub) {
		t.Fatalf("empty peer id not derived: %q", claims.PeerID)
	}
	if _, err := VerifyAdmissionCert(raw, rootPub[:20], now); err == nil {
		t.Fatal("wrong-length trusted root accepted")
	}
	if _, err := VerifyAdmissionCert(raw, nil, now); err != nil {
		t.Fatalf("nil root (self-signed semantics) rejected: %v", err)
	}
	// Issuance skew is unified across verify and the admission gate.
	future := AdmissionCert{
		Version:       AdmissionCertVersion,
		NetworkID:     DefaultNetworkID,
		PeerID:        "",
		SubjectPubKey: base64.RawURLEncoding.EncodeToString(subjectPub),
		IssuedAt:      now.Add(3 * time.Minute).Unix(),
		ExpiresAt:     now.Add(2 * time.Hour).Unix(),
		IssuerPubKey:  base64.RawURLEncoding.EncodeToString(rootPub),
	}
	rawFuture := signAdmissionWith(t, future, rootPriv)
	if _, err := VerifyAdmissionCert(rawFuture, rootPub, now); err != nil {
		t.Fatalf("skew verify: %v", err)
	}
	trust := NewTrustStore(rootPub)
	if _, err := checkAdmission(rawFuture, subjectPub, trust, DefaultNetworkID, now); err != nil {
		t.Fatalf("admission gate rejected skewed issuance: %v", err)
	}
}
