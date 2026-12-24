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
	"github.com/w3743/salp/pkg/pluginhost"
	"github.com/w3743/salp/pkg/pluginhost/pb"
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

func TestVerifyPublisherRevocationCrossPublisherRequiresRootCosign(t *testing.T) {
	rootPub, rootPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	trust := identity.NewTrustStore(rootPub)
	origIdent, err := identity.GenerateNodeIdentity()
	if err != nil {
		t.Fatal(err)
	}
	origPub, _ := origIdent.PublicKey()
	otherIdent, err := identity.GenerateNodeIdentity()
	if err != nil {
		t.Fatal(err)
	}
	otherPub, _ := otherIdent.PublicKey()
	otherPriv, _ := otherIdent.PrivateKey()
	cert, err := identity.IssueAdmissionCert(identity.AdmissionCert{
		SubjectPubKey: otherIdent.SignPublic,
		IssuedAt:      time.Now().Add(-time.Minute).Unix(),
		ExpiresAt:     time.Now().Add(time.Hour).Unix(),
	}, rootPriv)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte("cross-publisher-artifact"))
	base := PublisherRevocation{
		PluginID: "echo", Version: "0.1.0", ArtifactSHA256: hex.EncodeToString(sum[:]),
		PublisherPubkey:         otherPub,
		OriginalPublisherPubkey: origPub,
		AdmissionCert:           cert, Nonce: []byte("cross-nonce"),
		TimestampUnix: time.Now().Unix(),
	}
	if err := SignPublisherRevocation(&base, otherPriv); err != nil {
		t.Fatal(err)
	}
	// Cross-publisher without root co-signature is refused.
	if err := VerifyPublisherRevocation(&base, trust, time.Now()); err == nil {
		t.Fatal("cross-publisher revocation accepted without root co-signature")
	}
	// With an official-root co-signature over the same canonical bytes it is
	// accepted.
	canonical, err := canonicalRevocationBytes(&base)
	if err != nil {
		t.Fatal(err)
	}
	base.RootSignature = ed25519.Sign(rootPriv, canonical)
	if err := VerifyPublisherRevocation(&base, trust, time.Now()); err != nil {
		t.Fatalf("co-signed cross-publisher revocation: %v", err)
	}
	// Same-publisher revocation (original == signer) needs no co-signature.
	sameIdent, err := identity.GenerateNodeIdentity()
	if err != nil {
		t.Fatal(err)
	}
	samePub, _ := sameIdent.PublicKey()
	samePriv, _ := sameIdent.PrivateKey()
	sameCert, err := identity.IssueAdmissionCert(identity.AdmissionCert{
		SubjectPubKey: sameIdent.SignPublic,
		IssuedAt:      time.Now().Add(-time.Minute).Unix(),
		ExpiresAt:     time.Now().Add(time.Hour).Unix(),
	}, rootPriv)
	if err != nil {
		t.Fatal(err)
	}
	same := PublisherRevocation{
		PluginID: "echo", Version: "0.1.0", ArtifactSHA256: hex.EncodeToString(sum[:]),
		PublisherPubkey:         samePub,
		OriginalPublisherPubkey: samePub,
		AdmissionCert:           sameCert, Nonce: []byte("same-nonce"),
		TimestampUnix: time.Now().Unix(),
	}
	if err := SignPublisherRevocation(&same, samePriv); err != nil {
		t.Fatal(err)
	}
	if err := VerifyPublisherRevocation(&same, trust, time.Now()); err != nil {
		t.Fatalf("same-publisher revocation: %v", err)
	}
}

func TestRevocationStoreCommunityLookupEnforcesCrossPublisher(t *testing.T) {
	rootPub, rootPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	trust := identity.NewTrustStore(rootPub)
	guard := NewCommunityGuard(trust, CommunityLimits{MaxPublishesPerDay: 10})
	idx := NewCommunityPluginIndex(guard)
	identA, err := identity.GenerateNodeIdentity()
	if err != nil {
		t.Fatal(err)
	}
	pubA, _ := identA.PublicKey()
	privA, _ := identA.PrivateKey()
	identB, err := identity.GenerateNodeIdentity()
	if err != nil {
		t.Fatal(err)
	}
	pubB, _ := identB.PublicKey()
	privB, _ := identB.PrivateKey()
	certA, err := identity.IssueAdmissionCert(identity.AdmissionCert{
		SubjectPubKey: identA.SignPublic,
		IssuedAt:      time.Now().Add(-time.Minute).Unix(),
		ExpiresAt:     time.Now().Add(time.Hour).Unix(),
	}, rootPriv)
	if err != nil {
		t.Fatal(err)
	}
	certB, err := identity.IssueAdmissionCert(identity.AdmissionCert{
		SubjectPubKey: identB.SignPublic,
		IssuedAt:      time.Now().Add(-time.Minute).Unix(),
		ExpiresAt:     time.Now().Add(time.Hour).Unix(),
	}, rootPriv)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte("lookup-artifact"))
	sha := hex.EncodeToString(sum[:])
	now := time.Now()
	manifestA := &pb.PluginManifest{
		PluginId: "echo", Name: "Echo", Version: "0.1.0",
		RuntimeType:    pb.RuntimeType_RUNTIME_WASM_SANDBOX,
		ProtocolIds:    []string{"/pub/" + pluginhost.PublisherKeyPrefix(pubA) + "/echo/0.1.0/echo"},
		ArtifactSha256: sha, ArtifactSize: uint64(len(sum)),
		PublisherPubkey: pubA, AdmissionCert: certA,
	}
	if err := pluginhost.SignPluginManifestCommunity(manifestA, privA); err != nil {
		t.Fatal(err)
	}
	entryA := &pb.CommunityIndexEntry{
		Manifest: manifestA, ChunkHashes: []string{sha},
		PublishedAtUnix: now.Unix(), AdmissionCert: certA, Nonce: []byte("la-na"),
	}
	if err := SignCommunityEntry(entryA, privA, pubA); err != nil {
		t.Fatal(err)
	}
	if err := idx.Add(entryA, now); err != nil {
		t.Fatalf("index add: %v", err)
	}
	store, err := OpenRevocationStore(t.TempDir(), trust)
	if err != nil {
		t.Fatal(err)
	}
	store.SetOriginalPublisherLookup(idx.PublisherOf)
	// Legacy record (no declared original publisher) signed by B for A's hash.
	manifestB := &pb.PluginManifest{
		PluginId: "echo", Name: "Echo", Version: "0.1.0",
		RuntimeType:    pb.RuntimeType_RUNTIME_WASM_SANDBOX,
		ProtocolIds:    []string{"/pub/" + pluginhost.PublisherKeyPrefix(pubB) + "/echo/0.1.0/echo"},
		ArtifactSha256: sha, ArtifactSize: uint64(len(sum)),
		PublisherPubkey: pubB, AdmissionCert: certB,
	}
	if err := pluginhost.SignPluginManifestCommunity(manifestB, privB); err != nil {
		t.Fatal(err)
	}
	rec := &PublisherRevocation{
		PluginID: "echo", Version: "0.1.0", ArtifactSHA256: sha,
		PublisherPubkey: pubB, AdmissionCert: certB, Nonce: []byte("la-nb"),
		TimestampUnix: now.Unix(),
	}
	if err := SignPublisherRevocation(rec, privB); err != nil {
		t.Fatal(err)
	}
	if err := store.Add(rec, now); err == nil {
		t.Fatal("legacy cross-publisher revocation accepted without co-signature")
	}
	// With the official-root co-signature the same record is accepted.
	canonical, err := canonicalRevocationBytes(rec)
	if err != nil {
		t.Fatal(err)
	}
	rec.RootSignature = ed25519.Sign(rootPriv, canonical)
	if err := store.Add(rec, now); err != nil {
		t.Fatalf("co-signed legacy revocation: %v", err)
	}
}

func TestCommunityGuardPublishedAtWindow(t *testing.T) {
	entry, trust := makeValidEntry(t)
	guard := NewCommunityGuard(trust, CommunityLimits{MaxPublishesPerDay: 10})
	now := time.Now()
	if err := guard.Validate(entry, now); err != nil {
		t.Fatalf("baseline entry: %v", err)
	}
	// The window check precedes the signature check, so mutating the stamp
	// post-signing is sufficient to exercise rejection.
	future := &pb.CommunityIndexEntry{
		Manifest: entry.Manifest, ChunkHashes: entry.ChunkHashes,
		PublishedAtUnix: now.Add(time.Hour).Unix(), AdmissionCert: entry.AdmissionCert,
		Nonce: entry.Nonce, PublisherSig: entry.PublisherSig,
	}
	if err := guard.Validate(future, now); err == nil {
		t.Fatal("future published_at accepted")
	}
	stale := &pb.CommunityIndexEntry{
		Manifest: entry.Manifest, ChunkHashes: entry.ChunkHashes,
		PublishedAtUnix: now.Add(-25 * time.Hour).Unix(), AdmissionCert: entry.AdmissionCert,
		Nonce: entry.Nonce, PublisherSig: entry.PublisherSig,
	}
	if err := guard.Validate(stale, now); err == nil {
		t.Fatal("stale published_at accepted")
	}
	// A zero stamp skips the window check; the signature then covers the
	// zero value, which a signer producing zero stamps also does, so the
	// production zero path is exercised by signed-zero entries elsewhere.

	// AcceptLoaded trims stale stamps to the same 24h window.
	loaded := &pb.CommunityIndexEntry{
		Manifest: entry.Manifest, ChunkHashes: entry.ChunkHashes,
		PublishedAtUnix: now.Add(-48 * time.Hour).Unix(), AdmissionCert: entry.AdmissionCert,
		Nonce: entry.Nonce, PublisherSig: entry.PublisherSig,
	}
	guard.AcceptLoaded(loaded)
	guard.mu.Lock()
	times := guard.publishTimes[base64RawURL(loaded.Manifest.GetPublisherPubkey())]
	guard.mu.Unlock()
	if len(times) != 1 {
		t.Fatalf("window not trimmed on reload: %d stamps", len(times))
	}
}

func TestRevocationStoreSelfClaimCaughtByIndex(t *testing.T) {
	rootPub, rootPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	trust := identity.NewTrustStore(rootPub)
	guard := NewCommunityGuard(trust, CommunityLimits{MaxPublishesPerDay: 10})
	idx := NewCommunityPluginIndex(guard)
	identA, err := identity.GenerateNodeIdentity()
	if err != nil {
		t.Fatal(err)
	}
	pubA, _ := identA.PublicKey()
	privA, _ := identA.PrivateKey()
	identB, err := identity.GenerateNodeIdentity()
	if err != nil {
		t.Fatal(err)
	}
	pubB, _ := identB.PublicKey()
	privB, _ := identB.PrivateKey()
	certA, err := identity.IssueAdmissionCert(identity.AdmissionCert{
		SubjectPubKey: identA.SignPublic,
		IssuedAt:      time.Now().Add(-time.Minute).Unix(),
		ExpiresAt:     time.Now().Add(time.Hour).Unix(),
	}, rootPriv)
	if err != nil {
		t.Fatal(err)
	}
	certB, err := identity.IssueAdmissionCert(identity.AdmissionCert{
		SubjectPubKey: identB.SignPublic,
		IssuedAt:      time.Now().Add(-time.Minute).Unix(),
		ExpiresAt:     time.Now().Add(time.Hour).Unix(),
	}, rootPriv)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte("self-claim-artifact"))
	sha := hex.EncodeToString(sum[:])
	now := time.Now()
	manifestA := &pb.PluginManifest{
		PluginId: "echo", Name: "Echo", Version: "0.1.0",
		RuntimeType:    pb.RuntimeType_RUNTIME_WASM_SANDBOX,
		ProtocolIds:    []string{"/pub/" + pluginhost.PublisherKeyPrefix(pubA) + "/echo/0.1.0/echo"},
		ArtifactSha256: sha, ArtifactSize: uint64(len(sum)),
		PublisherPubkey: pubA, AdmissionCert: certA,
	}
	if err := pluginhost.SignPluginManifestCommunity(manifestA, privA); err != nil {
		t.Fatal(err)
	}
	entryA := &pb.CommunityIndexEntry{
		Manifest: manifestA, ChunkHashes: []string{sha},
		PublishedAtUnix: now.Unix(), AdmissionCert: certA, Nonce: []byte("sc-na"),
	}
	if err := SignCommunityEntry(entryA, privA, pubA); err != nil {
		t.Fatal(err)
	}
	if err := idx.Add(entryA, now); err != nil {
		t.Fatalf("index add: %v", err)
	}
	store, err := OpenRevocationStore(t.TempDir(), trust)
	if err != nil {
		t.Fatal(err)
	}
	store.SetOriginalPublisherLookup(idx.PublisherOf)
	manifestB := &pb.PluginManifest{
		PluginId: "echo", Name: "Echo", Version: "0.1.0",
		RuntimeType:    pb.RuntimeType_RUNTIME_WASM_SANDBOX,
		ProtocolIds:    []string{"/pub/" + pluginhost.PublisherKeyPrefix(pubB) + "/echo/0.1.0/echo"},
		ArtifactSha256: sha, ArtifactSize: uint64(len(sum)),
		PublisherPubkey: pubB, AdmissionCert: certB,
	}
	if err := pluginhost.SignPluginManifestCommunity(manifestB, privB); err != nil {
		t.Fatal(err)
	}
	// B revokes A's artifact and claims itself as the original publisher.
	rec := &PublisherRevocation{
		PluginID: "echo", Version: "0.1.0", ArtifactSHA256: sha,
		PublisherPubkey:         pubB,
		OriginalPublisherPubkey: pubB,
		AdmissionCert:           certB, Nonce: []byte("sc-nb"),
		TimestampUnix: now.Unix(),
	}
	if err := SignPublisherRevocation(rec, privB); err != nil {
		t.Fatal(err)
	}
	if err := store.Add(rec, now); err == nil {
		t.Fatal("self-claim cross-publisher revocation accepted")
	}
	// The official-root co-signature closes it.
	canonical, err := canonicalRevocationBytes(rec)
	if err != nil {
		t.Fatal(err)
	}
	rec.RootSignature = ed25519.Sign(rootPriv, canonical)
	if err := store.Add(rec, now); err != nil {
		t.Fatalf("co-signed self-claim revocation: %v", err)
	}
}
