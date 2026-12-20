package node

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"
	"time"

	"github.com/w3743/salp/pkg/identity"
)

func TestMultiPrivateNetworkIsolation(t *testing.T) {
	now := time.Now()
	makeNet := func(id string) (ed25519.PublicKey, ed25519.PrivateKey, *identity.TrustStore) {
		t.Helper()
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return pub, priv, identity.NewTrustStore(pub)
	}

	rootAPub, rootAPriv, trustA := makeNet("salp-aaaa")
	rootBPub, rootBPriv, trustB := makeNet("salp-bbbb")

	devA := testDevice(t)
	devB := testDevice(t)

	certA, err := signedAdmission("salp-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", devA.SignPublic, rootAPriv, 30*24*time.Hour, now)
	if err != nil {
		t.Fatalf("signedAdmission A: %v", err)
	}
	certB, err := signedAdmission("salp-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", devB.SignPublic, rootBPriv, 30*24*time.Hour, now)
	if err != nil {
		t.Fatalf("signedAdmission B: %v", err)
	}

	// Valid against their own network roots.
	if _, err := identity.VerifyAdmissionCert(certA, rootAPub, now); err != nil {
		t.Fatalf("certA failed against rootA: %v", err)
	}
	if _, err := identity.VerifyAdmissionCert(certB, rootBPub, now); err != nil {
		t.Fatalf("certB failed against rootB: %v", err)
	}

	// Strictly rejected across distinct private network roots.
	if _, err := identity.VerifyAdmissionCert(certA, rootBPub, now); err == nil {
		t.Fatal("certA must NOT verify against rootB")
	}
	if _, err := identity.VerifyAdmissionCert(certB, rootAPub, now); err == nil {
		t.Fatal("certB must NOT verify against rootA")
	}

	// AdmissionTLS also rejects cross-network identity mismatch.
	privA, err := devA.PrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(privA)
	_, verifyA, err := identity.AdmissionTLS(privA, certA, trustA, "salp-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	if err != nil {
		t.Fatalf("AdmissionTLS A: %v", err)
	}
	privB, err := devB.PrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(privB)
	if _, _, err := identity.AdmissionTLS(privB, certB, trustA, "salp-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"); err == nil {
		t.Fatal("AdmissionTLS must reject certB under trustA/netA")
	}
	if _, _, err := identity.AdmissionTLS(privA, certA, trustB, "salp-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"); err == nil {
		t.Fatal("AdmissionTLS must reject certA under trustB/netB")
	}
	if verifyA == nil {
		t.Fatal("expected non-nil verifier for netA")
	}
}
