package identity

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"testing"
	"time"
)

func TestAdmissionTLSBindsNetworkKeyAndRevocation(t *testing.T) {
	root, issuer, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, wrong, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	trust := NewTrustStore(root)
	cert, err := IssueAdmissionCert(AdmissionCert{NetworkID: "mesh", SubjectPubKey: base64.RawURLEncoding.EncodeToString(pub), IssuedAt: time.Now().Add(-time.Minute).Unix(), ExpiresAt: time.Now().Add(time.Hour).Unix()}, issuer)
	if err != nil {
		t.Fatal(err)
	}
	wrapped, verify, err := AdmissionTLS(priv, cert, trust, "mesh")
	if err != nil {
		t.Fatal(err)
	}
	if err = verify(wrapped.Certificate); err != nil {
		t.Fatal(err)
	}
	for _, pair := range []struct {
		key     ed25519.PrivateKey
		network string
		roots   *TrustStore
	}{{wrong, "mesh", trust}, {priv, "other", trust}, {priv, "mesh", NewTrustStore()}} {
		if _, _, err = AdmissionTLS(pair.key, cert, pair.roots, pair.network); err == nil {
			t.Fatal("accepted wrong key, network or root")
		}
	}
	trust.RevokePeer(PeerIDFromPublic(pub))
	if err = verify(wrapped.Certificate); !errors.Is(err, RevokedError) {
		t.Fatalf("revoked peer: %v", err)
	}
}
