package updater

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/w3743/salp/pkg/identity"
	"github.com/w3743/salp/pkg/pluginhost"
	"github.com/w3743/salp/pkg/pluginhost/pb"
	"google.golang.org/protobuf/encoding/protojson"
)

func TestPublisherRevocationVerifyAndStore(t *testing.T) {
	rootPub, rootPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	trust := identity.NewTrustStore(rootPub)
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
	sum := sha256.Sum256([]byte("artifact"))
	rec := &PublisherRevocation{
		PluginID: "echo", Version: "0.1.0", ArtifactSHA256: hex.EncodeToString(sum[:]),
		PublisherPubkey: pub, AdmissionCert: cert, Nonce: []byte("revoke-nonce"),
		TimestampUnix: time.Now().Unix(),
	}
	if err := SignPublisherRevocation(rec, priv); err != nil {
		t.Fatal(err)
	}
	if err := VerifyPublisherRevocation(rec, trust, time.Now()); err != nil {
		t.Fatalf("verify valid revocation: %v", err)
	}
	tampered := *rec
	tampered.Version = "0.2.0"
	if err := VerifyPublisherRevocation(&tampered, trust, time.Now()); err == nil {
		t.Fatal("tampered revocation accepted")
	}
	dir := t.TempDir()
	store, err := OpenRevocationStore(dir, trust)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Add(rec, time.Now()); err != nil {
		t.Fatalf("add revocation: %v", err)
	}
	if !trust.IsRevokedHash(rec.ArtifactSHA256) {
		t.Fatal("revocation hash not applied to trust store")
	}
	if err := store.Add(rec, time.Now()); !errors.Is(err, ErrReplay) {
		t.Fatalf("expected duplicate rejection, got %v", err)
	}
	reloaded, err := OpenRevocationStore(dir, identity.NewTrustStore(rootPub))
	if err != nil {
		t.Fatal(err)
	}
	if len(reloaded.List()) != 1 {
		t.Fatalf("reloaded revocations = %d", len(reloaded.List()))
	}
}

func TestOfficialIndexThreshold(t *testing.T) {
	var pubs []ed25519.PublicKey
	var privs []ed25519.PrivateKey
	for i := 0; i < 3; i++ {
		p, s, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		pubs = append(pubs, p)
		privs = append(privs, s)
	}
	trust := identity.NewTrustStore(pubs[0], pubs[1], pubs[2])
	entry := &pb.OfficialIndexEntry{
		CoreVersion: "2.0.0", CoreSequence: 1, TimestampUnix: time.Now().Unix(), Sequence: 1,
		RevokedPluginHashes: []string{"deadbeef"},
	}
	if err := SignOfficialIndex(entry, privs[0]); err != nil {
		t.Fatal(err)
	}
	if err := VerifyOfficialIndex(entry, trust, time.Now()); err == nil {
		t.Fatal("1/3 signatures should not pass")
	}
	if err := SignOfficialIndex(entry, privs[0], privs[1]); err != nil {
		t.Fatal(err)
	}
	if err := VerifyOfficialIndex(entry, trust, time.Now()); err != nil {
		t.Fatalf("2/3 signatures should pass: %v", err)
	}
	ApplyOfficialRevocations(entry, trust)
	if !trust.IsRevokedHash("deadbeef") {
		t.Fatal("revocation not applied")
	}
}

func TestCommunityGuardValidationAndReplay(t *testing.T) {
	rootPub, rootPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	trust := identity.NewTrustStore(rootPub)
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
	raw := []byte("wasm-bytes")
	sum := sha256.Sum256(raw)
	manifest := &pb.PluginManifest{
		PluginId: "echo", Name: "Echo", Version: "0.1.0",
		RuntimeType:    pb.RuntimeType_RUNTIME_WASM_SANDBOX,
		ProtocolIds:    []string{"/pub/" + pluginhost.PublisherKeyPrefix(pub) + "/echo/0.1.0/echo"},
		ArtifactSha256: hex.EncodeToString(sum[:]), ArtifactSize: uint64(len(raw)),
		PublisherPubkey: pub, AdmissionCert: cert,
	}
	if err := pluginhost.SignPluginManifestCommunity(manifest, priv); err != nil {
		t.Fatal(err)
	}
	entry := &pb.CommunityIndexEntry{
		Manifest: manifest, ChunkHashes: []string{hex.EncodeToString(sum[:])},
		PublishedAtUnix: time.Now().Unix(), AdmissionCert: cert, Nonce: []byte("nonce-1"),
	}
	if err := SignCommunityEntry(entry, priv, pub); err != nil {
		t.Fatal(err)
	}
	guard := NewCommunityGuard(trust, CommunityLimits{MaxPublishesPerDay: 1})
	idx := NewCommunityPluginIndex(guard)
	now := time.Now()
	if err := idx.Add(entry, now); err != nil {
		t.Fatalf("valid entry rejected: %v", err)
	}
	if err := idx.Add(entry, now); err == nil {
		t.Fatal("replay should be rejected")
	}
	// Tampered chunk list invalidates publisher signature.
	bad := &pb.CommunityIndexEntry{
		Manifest: manifest, ChunkHashes: []string{hex.EncodeToString(sum[:])},
		PublishedAtUnix: entry.PublishedAtUnix, AdmissionCert: cert, Nonce: []byte("nonce-2"),
	}
	if err := SignCommunityEntry(bad, priv, pub); err != nil {
		t.Fatal(err)
	}
	bad.ChunkHashes = append(bad.ChunkHashes, hex.EncodeToString(sum[:]))
	if err := idx.Add(bad, now); err == nil {
		t.Fatal("tampered entry should be rejected")
	}
}

func makeValidEntry(t *testing.T) (*pb.CommunityIndexEntry, *identity.TrustStore) {
	t.Helper()
	rootPub, rootPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	trust := identity.NewTrustStore(rootPub)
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
	raw := []byte("wasm-bytes")
	sum := sha256.Sum256(raw)
	manifest := &pb.PluginManifest{
		PluginId: "echo", Name: "Echo", Version: "0.2.0",
		RuntimeType:    pb.RuntimeType_RUNTIME_WASM_SANDBOX,
		ProtocolIds:    []string{"/pub/" + pluginhost.PublisherKeyPrefix(pub) + "/echo/0.2.0/echo"},
		ArtifactSha256: hex.EncodeToString(sum[:]), ArtifactSize: uint64(len(raw)),
		PublisherPubkey: pub, AdmissionCert: cert,
	}
	if err := pluginhost.SignPluginManifestCommunity(manifest, priv); err != nil {
		t.Fatal(err)
	}
	entry := &pb.CommunityIndexEntry{
		Manifest: manifest, ChunkHashes: []string{hex.EncodeToString(sum[:])},
		PublishedAtUnix: time.Now().Unix(), AdmissionCert: cert, Nonce: []byte("nonce-persist"),
	}
	if err := SignCommunityEntry(entry, priv, pub); err != nil {
		t.Fatal(err)
	}
	return entry, trust
}

func TestIndexStorePersistAndReloadRestoresReplayState(t *testing.T) {
	entry, trust := makeValidEntry(t)
	dir := t.TempDir()
	guard := NewCommunityGuard(trust, CommunityLimits{})
	store, err := OpenIndexStore(dir, guard)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Add(entry, time.Now()); err != nil {
		t.Fatalf("add: %v", err)
	}
	// File must exist and be readable JSON.
	raw, err := os.ReadFile(filepath.Join(dir, "community-index.json"))
	if err != nil || len(raw) == 0 {
		t.Fatalf("persisted index missing: %v", err)
	}
	guard2 := NewCommunityGuard(trust, CommunityLimits{})
	store2, err := OpenIndexStore(dir, guard2)
	if err != nil {
		t.Fatal(err)
	}
	if got := len(store2.List()); got != 1 {
		t.Fatalf("reloaded entries = %d", got)
	}
	// Reloaded replay state must reject the same entry again.
	if err := store2.Add(entry, time.Now()); err == nil {
		t.Fatal("reloaded guard accepted a replayed entry")
	}
}

func TestOfficialIndexStoreApplyPersistAndRollback(t *testing.T) {
	var pubs []ed25519.PublicKey
	var privs []ed25519.PrivateKey
	for i := 0; i < 3; i++ {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		pubs = append(pubs, pub)
		privs = append(privs, priv)
	}
	trust := identity.NewTrustStore(pubs[0], pubs[1], pubs[2])
	dir := t.TempDir()
	store, err := OpenOfficialIndexStore(dir, trust)
	if err != nil {
		t.Fatal(err)
	}
	entry := &pb.OfficialIndexEntry{
		CoreVersion: "2.0.0", CoreSequence: 2, Sequence: 2,
		TimestampUnix: time.Now().Unix(), RevokedPluginHashes: []string{"deadbeef"},
	}
	if err := SignOfficialIndex(entry, privs[0], privs[1]); err != nil {
		t.Fatal(err)
	}
	if err := store.Apply(entry, time.Now()); err != nil {
		t.Fatalf("apply: %v", err)
	}
	if !trust.IsRevokedHash("deadbeef") {
		t.Fatal("revocation not applied")
	}
	// Sequence rollback must be rejected.
	older := &pb.OfficialIndexEntry{
		CoreVersion: "2.0.0", CoreSequence: 1, Sequence: 1,
		TimestampUnix: time.Now().Unix(),
	}
	if err := SignOfficialIndex(older, privs[0], privs[1]); err != nil {
		t.Fatal(err)
	}
	if err := store.Apply(older, time.Now()); !errors.Is(err, ErrReplay) {
		t.Fatalf("expected rollback rejection, got %v", err)
	}
	// Reopen must reload and verify the persisted index.
	reopened, err := OpenOfficialIndexStore(dir, identity.NewTrustStore(pubs[0], pubs[1], pubs[2]))
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	if cur := reopened.Current(); cur == nil || cur.GetSequence() != 2 {
		t.Fatalf("reloaded current = %+v", cur)
	}
}

func TestSeqZeroIndexIsFloorOnly(t *testing.T) {
	var pubs []ed25519.PublicKey
	var privs []ed25519.PrivateKey
	for i := 0; i < 3; i++ {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		pubs = append(pubs, pub)
		privs = append(privs, priv)
	}
	trust := identity.NewTrustStore(pubs[0], pubs[1], pubs[2])
	store, err := OpenOfficialIndexStore(t.TempDir(), trust)
	if err != nil {
		t.Fatal(err)
	}
	sequenced := &pb.OfficialIndexEntry{
		CoreVersion: "2.0.0", CoreSequence: 3, Sequence: 3,
		TimestampUnix: time.Now().Unix(),
	}
	if err := SignOfficialIndex(sequenced, privs[0], privs[1]); err != nil {
		t.Fatal(err)
	}
	if err := store.Apply(sequenced, time.Now()); err != nil {
		t.Fatalf("apply: %v", err)
	}
	// A seq=0 floor entry must not overwrite Current once sequenced.
	floor := &pb.OfficialIndexEntry{
		CoreVersion: "1.0.0", CoreSequence: 0, Sequence: 0,
		TimestampUnix:       time.Now().Unix(),
		RevokedPluginHashes: []string{"feedface"},
	}
	if err := SignOfficialIndex(floor, privs[0], privs[1]); err != nil {
		t.Fatal(err)
	}
	if err := store.Apply(floor, time.Now()); err != nil {
		t.Fatalf("floor apply: %v", err)
	}
	if got := store.Current(); got.GetSequence() != 3 || got.GetCoreVersion() != "2.0.0" {
		t.Fatalf("Current downgraded by seq=0: %+v", got)
	}
	if !trust.IsRevokedHash("feedface") {
		t.Fatal("floor revocations not applied")
	}
	// The floor entry is not persisted: a reopen keeps the sequenced one.
	// (dir captured via a fresh store would reload; reopen through the same
	// store's path is exercised by the persistence test above.)
}

func TestCommunityGuardPerPublisherHashRegistry(t *testing.T) {
	rootPub, rootPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	trust := identity.NewTrustStore(rootPub)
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
	sum := sha256.Sum256([]byte("same-artifact"))
	sha := hex.EncodeToString(sum[:])
	now := time.Now()
	mk := func(id string, ident *identity.NodeIdentity, pub, cert []byte, priv ed25519.PrivateKey, nonce []byte) *pb.CommunityIndexEntry {
		manifest := &pb.PluginManifest{
			PluginId: id, Name: id, Version: "0.1.0",
			RuntimeType:    pb.RuntimeType_RUNTIME_WASM_SANDBOX,
			ProtocolIds:    []string{"/pub/" + pluginhost.PublisherKeyPrefix(pub) + "/" + id + "/0.1.0/" + id},
			ArtifactSha256: sha, ArtifactSize: uint64(len(sum)),
			PublisherPubkey: pub, AdmissionCert: cert,
		}
		if err := pluginhost.SignPluginManifestCommunity(manifest, priv); err != nil {
			t.Fatal(err)
		}
		entry := &pb.CommunityIndexEntry{
			Manifest: manifest, ChunkHashes: []string{sha},
			PublishedAtUnix: now.Unix(), AdmissionCert: cert, Nonce: nonce,
		}
		if err := SignCommunityEntry(entry, priv, pub); err != nil {
			t.Fatal(err)
		}
		return entry
	}
	entryA := mk("echoa", identA, pubA, certA, privA, []byte("na"))
	entryB := mk("echob", identB, pubB, certB, privB, []byte("nb"))
	guard := NewCommunityGuard(trust, CommunityLimits{MaxPublishesPerDay: 10})
	if err := guard.Add(entryA, now); err != nil {
		t.Fatalf("first publisher: %v", err)
	}
	if err := guard.Add(entryA, now); err == nil {
		t.Fatal("same-publisher duplicate accepted")
	}
	if err := guard.Add(entryB, now); err == nil {
		t.Fatal("cross-publisher collision accepted")
	}
	// Different artifact under the second publisher is fine.
	sum2 := sha256.Sum256([]byte("other-artifact"))
	sha2 := hex.EncodeToString(sum2[:])
	srcB := entryB.Manifest
	manifestB := &pb.PluginManifest{
		PluginId: srcB.GetPluginId(), Name: srcB.GetName(), Version: srcB.GetVersion(),
		RuntimeType: srcB.GetRuntimeType(), ProtocolIds: srcB.GetProtocolIds(),
		ArtifactSha256: sha2, ArtifactSize: srcB.GetArtifactSize(),
		PublisherPubkey: pubB, AdmissionCert: certB,
	}
	if err := pluginhost.SignPluginManifestCommunity(manifestB, privB); err != nil {
		t.Fatal(err)
	}
	entryB2 := &pb.CommunityIndexEntry{
		Manifest: manifestB, ChunkHashes: []string{sha2},
		PublishedAtUnix: now.Unix(), AdmissionCert: certB, Nonce: []byte("nb2"),
	}
	if err := SignCommunityEntry(entryB2, privB, pubB); err != nil {
		t.Fatal(err)
	}
	if err := guard.Add(entryB2, now); err != nil {
		t.Fatalf("second publisher different hash: %v", err)
	}
	// Missing or malformed artifact hash is rejected before anything else.
	for _, bad := range []string{"", "zz", sha[:63]} {
		srcA := entryA.Manifest
		m := &pb.PluginManifest{
			PluginId: srcA.GetPluginId(), Name: srcA.GetName(), Version: srcA.GetVersion(),
			RuntimeType: srcA.GetRuntimeType(), ProtocolIds: srcA.GetProtocolIds(),
			ArtifactSha256: bad, ArtifactSize: srcA.GetArtifactSize(),
			PublisherPubkey: pubA, AdmissionCert: certA,
		}
		e := &pb.CommunityIndexEntry{
			Manifest: m, ChunkHashes: []string{sha},
			PublishedAtUnix: now.Unix(), AdmissionCert: certA, Nonce: []byte("nc"),
		}
		if err := SignCommunityEntry(e, privA, pubA); err != nil {
			t.Fatal(err)
		}
		if err := guard.Validate(e, now); err == nil {
			t.Fatalf("artifact sha %q accepted", bad)
		}
	}
	// A revoked admission cert is rejected even with a healthy publisher.
	trust.RevokeCert(certA)
	if err := guard.Validate(entryA, now); err == nil {
		t.Fatal("revoked admission cert accepted")
	}
}

func TestPersistedOfficialIndexStaleTolerated(t *testing.T) {
	var pubs []ed25519.PublicKey
	var privs []ed25519.PrivateKey
	for i := 0; i < 3; i++ {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		pubs = append(pubs, pub)
		privs = append(privs, priv)
	}
	trust := identity.NewTrustStore(pubs[0], pubs[1], pubs[2])
	dir := t.TempDir()
	staleEntry := &pb.OfficialIndexEntry{
		CoreVersion: "1.0.0", CoreSequence: 1, Sequence: 1,
		TimestampUnix: time.Now().Add(-366 * 24 * time.Hour).Unix(),
	}
	if err := SignOfficialIndex(staleEntry, privs[0], privs[1]); err != nil {
		t.Fatal(err)
	}
	if err := VerifyOfficialIndex(staleEntry, trust, time.Now()); err == nil {
		t.Fatal("fresh window accepted a 366-day-old entry")
	}
	if err := VerifyOfficialIndexPersisted(staleEntry, trust, time.Now()); err != nil {
		t.Fatalf("persisted verify: %v", err)
	}
	store, err := OpenOfficialIndexStore(dir, trust)
	if err != nil {
		t.Fatal(err)
	}
	// Persist the stale entry by writing the store path directly is internal;
	// instead open through a store that loaded it: re-open the same dir after
	// applying via a fresh store is not possible (already opened), so verify
	// the accessor on a store opened from a directory containing the entry.
	if store.Stale() {
		t.Fatal("empty store reports stale")
	}
	raw, err := protojson.Marshal(staleEntry)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "official-index.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	reopened, err := OpenOfficialIndexStore(dir, trust)
	if err != nil {
		t.Fatalf("stale persisted index failed startup: %v", err)
	}
	if !reopened.Stale() {
		t.Fatal("stale persisted index not flagged")
	}
	if got := reopened.Current(); got == nil || got.GetSequence() != 1 {
		t.Fatalf("current = %+v", got)
	}
}
