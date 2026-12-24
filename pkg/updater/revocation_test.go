package updater

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/w3743/salp/pkg/identity"
)

func makeRevocation(t *testing.T) (*PublisherRevocation, ed25519.PublicKey) {
	t.Helper()
	rootPub, rootPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ident, err := identity.GenerateNodeIdentity()
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := ident.PublicKey()
	priv, _ := ident.PrivateKey()
	cert, err := identity.IssueAdmissionCert(identity.AdmissionCert{
		SubjectPubKey: ident.SignPublic,
		IssuedAt:      time.Now().Add(-time.Minute).Unix(),
		ExpiresAt:     time.Now().Add(time.Hour).Unix(),
	}, rootPriv)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte("revocation-gossip-artifact"))
	rec := &PublisherRevocation{
		PluginID: "echo", Version: "0.3.0", ArtifactSHA256: hex.EncodeToString(sum[:]),
		PublisherPubkey: pub, AdmissionCert: cert, Nonce: []byte("gossip-nonce"),
		TimestampUnix: time.Now().Unix(),
	}
	if err := SignPublisherRevocation(rec, priv); err != nil {
		t.Fatal(err)
	}
	return rec, rootPub
}

func TestRevocationStoreGossipSync(t *testing.T) {
	rec, rootPub := makeRevocation(t)
	storeA, err := OpenRevocationStore(t.TempDir(), identity.NewTrustStore(rootPub))
	if err != nil {
		t.Fatal(err)
	}
	if err := storeA.Add(rec, time.Now()); err != nil {
		t.Fatalf("add revocation: %v", err)
	}
	trustB := identity.NewTrustStore(rootPub)
	storeB, err := OpenRevocationStore(t.TempDir(), trustB)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	mux := &gossipMux{handler: storeA.HandleGossipStream, peer: "peer-a"}
	merged, err := storeB.SyncWithPeer(ctx, mux, "peer-a")
	if err != nil {
		t.Fatalf("sync revocations: %v", err)
	}
	if merged != 1 || len(storeB.List()) != 1 {
		t.Fatalf("merged=%d list=%d", merged, len(storeB.List()))
	}
	if !trustB.IsRevokedHash(rec.ArtifactSHA256) {
		t.Fatal("synced revocation not applied to trust store")
	}
}

func TestVerifyPublisherRevocationZeroNowAndTamper(t *testing.T) {
	rec, rootPub := makeRevocation(t)
	trust := identity.NewTrustStore(rootPub)

	// Passing zero time.Time{} resolves now before verifying AdmissionCert.
	if err := VerifyPublisherRevocation(rec, trust, time.Time{}); err != nil {
		t.Fatalf("expected valid revocation with zero now, got %v", err)
	}

	// Tampered timestamp fails signature check.
	bad := *rec
	bad.TimestampUnix = time.Now().Add(48 * time.Hour).Unix()
	if err := VerifyPublisherRevocation(&bad, trust, time.Now()); err == nil {
		t.Fatal("expected tampered timestamp to fail verification")
	}
}

func TestRevocationStoreAppliesCertAndPeerClasses(t *testing.T) {
	rootPub, rootPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ident, err := identity.GenerateNodeIdentity()
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := ident.PublicKey()
	priv, _ := ident.PrivateKey()
	ac, err := identity.IssueAdmissionCert(identity.AdmissionCert{
		NetworkID:     "net-1",
		SubjectPubKey: base64.RawURLEncoding.EncodeToString(pub),
		IssuedAt:      time.Now().Add(-time.Minute).Unix(),
		ExpiresAt:     time.Now().Add(time.Hour).Unix(),
	}, rootPriv)
	if err != nil {
		t.Fatal(err)
	}
	var acDec identity.AdmissionCert
	if err := json.Unmarshal(ac, &acDec); err != nil {
		t.Fatal(err)
	}
	rec := &PublisherRevocation{
		PluginID: "echo", Version: "0.3.0",
		ArtifactSHA256:  strings.Repeat("a", 64),
		PublisherPubkey: pub, AdmissionCert: ac,
		Nonce: []byte("n"), TimestampUnix: time.Now().Unix(),
	}
	if err := SignPublisherRevocation(rec, priv); err != nil {
		t.Fatal(err)
	}
	trust := identity.NewTrustStore(rootPub)
	store, err := OpenRevocationStore(t.TempDir(), trust)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Add(rec, time.Now()); err != nil {
		t.Fatalf("add: %v", err)
	}
	if !trust.IsRevokedPeer(acDec.PeerID, nil) {
		t.Fatal("peer id class not applied")
	}
	if !trust.IsRevokedPeer(acDec.SubjectPubKey, nil) {
		t.Fatal("subject pubkey class not applied")
	}
	if !trust.IsRevokedCert(ac) {
		t.Fatal("canonical cert not revoked")
	}
	// Same logical cert re-encoded with different key order must match too.
	var m map[string]any
	if err := json.Unmarshal(ac, &m); err != nil {
		t.Fatal(err)
	}
	reordered, err := json.Marshal(map[string]any{
		"signature":      m["signature"],
		"issuer_pubkey":  m["issuer_pubkey"],
		"issued_at":      m["issued_at"],
		"expires_at":     m["expires_at"],
		"subject_pubkey": m["subject_pubkey"],
		"peer_id":        m["peer_id"],
		"network_id":     m["network_id"],
		"v":              m["v"],
	})
	if err != nil {
		t.Fatal(err)
	}
	if !trust.IsRevokedCert(reordered) {
		t.Fatal("re-encoded cert did not match canonical fingerprint")
	}
}
