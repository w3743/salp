package pluginhost

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/w3743/salp/pkg/identity"
	"github.com/w3743/salp/pkg/pluginhost/pb"
	"github.com/w3743/salp/pkg/pluginhost/wasm"
)

func genKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

func TestCommunityCannotUseOfficialNamespace(t *testing.T) {
	pub, _ := genKey(t)
	if err := EnforceNamespace(pb.TrustTier_TRUST_TIER_COMMUNITY, pub, "/salp/official/im/1.0"); !errors.Is(err, ErrNamespaceViolation) {
		t.Fatalf("expected namespace violation, got %v", err)
	}
	prefix := "/pub/" + PublisherKeyPrefix(pub) + "/acme/1.0/echo"
	if err := EnforceNamespace(pb.TrustTier_TRUST_TIER_COMMUNITY, pub, prefix); err != nil {
		t.Fatalf("valid community namespace rejected: %v", err)
	}
	if err := EnforceNamespace(pb.TrustTier_TRUST_TIER_OFFICIAL, pub, "/salp/official/im/1.0"); err != nil {
		t.Fatalf("official namespace rejected: %v", err)
	}
	if err := EnforceNamespace(pb.TrustTier_TRUST_TIER_OFFICIAL, pub, prefix); !errors.Is(err, ErrNamespaceViolation) {
		t.Fatalf("official plugin must be restricted, got %v", err)
	}
	if err := EnforceNamespace(pb.TrustTier_TRUST_TIER_REVOKED, pub, "/salp/official/im/1.0"); !errors.Is(err, ErrRevoked) {
		t.Fatalf("revoked plugin must not register, got %v", err)
	}
}

func TestVerifyPluginPackageOfficialCommunityAndRevoked(t *testing.T) {
	pub1, priv1 := genKey(t)
	pub2, priv2 := genKey(t)
	pub3, priv3 := genKey(t)
	roots := []ed25519.PublicKey{pub1, pub2, pub3}
	trust := identity.NewTrustStore(pub1, pub2, pub3)

	official := &pb.PluginManifest{
		PluginId: "im", Name: "IM", Version: "1.0.0",
		RuntimeType: pb.RuntimeType_RUNTIME_BUILTIN,
		ProtocolIds: []string{"/salp/official/im/1.0"},
	}
	if err := AddOfficialSignature(official, priv1); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyPluginPackage(official, "", trust); err == nil {
		t.Fatal("1 of 3 official signatures must not meet the 2/3 threshold")
	}
	if err := AddOfficialSignature(official, priv2); err != nil {
		t.Fatal(err)
	}
	tier, err := VerifyPluginPackage(official, "", trust)
	if err != nil || tier != pb.TrustTier_TRUST_TIER_OFFICIAL {
		t.Fatalf("official verify: tier=%v err=%v", tier, err)
	}
	_ = priv3

	// Community plugin.
	pub, priv := genKey(t)
	ident, err := identity.GenerateNodeIdentity()
	if err != nil {
		t.Fatal(err)
	}
	cert, err := identity.IssueAdmissionCert(identity.AdmissionCert{
		SubjectPubKey: ident.SignPublic,
		IssuedAt:      time.Now().Add(-time.Minute).Unix(),
		ExpiresAt:     time.Now().Add(time.Hour).Unix(),
	}, priv1)
	if err != nil {
		t.Fatal(err)
	}
	community := &pb.PluginManifest{
		PluginId: "echo", Name: "Echo", Version: "0.1.0",
		RuntimeType:     pb.RuntimeType_RUNTIME_WASM_SANDBOX,
		ProtocolIds:     []string{"/pub/" + PublisherKeyPrefix(identPub(t, ident)) + "/echo/0.1.0/echo"},
		PublisherPubkey: identPub(t, ident),
		AdmissionCert:   cert,
	}
	_ = pub
	_ = priv
	if err := SignPluginManifestCommunity(community, identPriv(t, ident)); err != nil {
		t.Fatal(err)
	}
	tier, err = VerifyPluginPackage(community, "", trust)
	if err != nil || tier != pb.TrustTier_TRUST_TIER_COMMUNITY {
		t.Fatalf("community verify: tier=%v err=%v", tier, err)
	}
	// Tampering with the manifest must invalidate the publisher signature.
	community.Name = "Tampered"
	if _, err := VerifyPluginPackage(community, "", trust); !errors.Is(err, ErrSignatureInvalid) {
		t.Fatalf("expected signature error, got %v", err)
	}
	// Revocation by publisher key.
	trust.RevokePublisher(base64.RawURLEncoding.EncodeToString(community.PublisherPubkey))
	if tier, err := VerifyPluginPackage(community, "", trust); tier != pb.TrustTier_TRUST_TIER_REVOKED || err == nil {
		t.Fatalf("expected revoked tier, got %v err=%v", tier, err)
	}
	_ = roots
}

func identPriv(t *testing.T, ident *identity.NodeIdentity) ed25519.PrivateKey {
	t.Helper()
	priv, err := ident.PrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	return priv
}

func identPub(t *testing.T, ident *identity.NodeIdentity) []byte {
	t.Helper()
	pub, err := ident.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	return pub
}

func TestCapabilityGuardCrossPluginAndQuota(t *testing.T) {
	g := NewCapabilityGuard()
	if err := g.Grant("plugin-a", []*pb.Capability{
		{Type: CapKVRW, Scope: "64"},
		{Type: CapNetDial, Scope: "/pub/abc/"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := g.Grant("plugin-b", []*pb.Capability{{Type: CapKVRW, Scope: "64"}}); err != nil {
		t.Fatal(err)
	}
	if err := g.Authorize("plugin-a", CapNetDial, "/pub/abc/echo/1.0"); err != nil {
		t.Fatalf("authorized protocol denied: %v", err)
	}
	if err := g.Authorize("plugin-b", CapNetDial, "/pub/abc/echo/1.0"); !errors.Is(err, ErrCapabilityDenied) {
		t.Fatalf("plugin-b should not dial without grant: %v", err)
	}
	if err := g.Consume("plugin-a", CapKVRW, 32); err != nil {
		t.Fatal(err)
	}
	if err := g.Consume("plugin-a", CapKVRW, 64); !errors.Is(err, ErrQuotaDenied) {
		t.Fatalf("expected quota denial, got %v", err)
	}
	if err := g.Consume("plugin-b", CapKVRW, 10); err != nil {
		t.Fatalf("plugin-b quota should be independent: %v", err)
	}
}

func TestWASMEngineRejectsInvalidAndConfiguresLimits(t *testing.T) {
	eng, err := wasm.NewEngine(wasm.Config{MaxMemoryPages: 16, Timeout: time.Second, KVQuotaBytes: 1024})
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close(t.Context())
	if eng.Config().MaxMemoryPages != 16 {
		t.Fatalf("max pages = %d", eng.Config().MaxMemoryPages)
	}
	if err := eng.Validate([]byte("not wasm")); err == nil {
		t.Fatal("expected invalid wasm rejection")
	}
}

func TestIPCRuntimeTokenAuthentication(t *testing.T) {
	rt := NewIPCRuntime()
	var rnd [6]byte
	_, _ = rand.Read(rnd[:])
	endpoint := "salp-ipc-" + hex.EncodeToString(rnd[:])
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- rt.Serve(ctx, endpoint, "secret-token", func(ctx context.Context, conn net.Conn) error {
			buf := make([]byte, 16)
			n, err := conn.Read(buf)
			if err != nil {
				return err
			}
			_, err = conn.Write(buf[:n])
			return err
		})
	}()
	// Give the listener a moment to bind before dialing.
	var conn net.Conn
	var err error
	for i := 0; i < 50; i++ {
		conn, err = rt.Dial(context.Background(), endpoint, "secret-token")
		if err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("dial IPC: %v", err)
	}
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	resp := make([]byte, 5)
	if _, err := io.ReadFull(conn, resp); err != nil {
		t.Fatalf("read echoed bytes: %v", err)
	}
	if string(resp) != "hello" {
		t.Fatalf("echo = %q", resp)
	}
	_ = conn.Close()
	// Wrong token must be rejected without invoking the handler.
	bad, err := rt.Dial(context.Background(), endpoint, "wrong-token")
	if err == nil {
		_ = bad.SetDeadline(time.Now().Add(2 * time.Second))
		_, _ = bad.Write([]byte("x"))
		buf := make([]byte, 1)
		if n, rerr := bad.Read(buf); rerr == nil && n > 0 {
			t.Fatal("wrong token was accepted")
		}
		_ = bad.Close()
	}
	cancel()
	_ = rt.Close()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("IPC serve did not stop")
	}
}

func TestManagerInstallCommunityPluginPipeline(t *testing.T) {
	rootPub, rootPriv := genKey(t)
	trust := identity.NewTrustStore(rootPub)
	ident, err := identity.GenerateNodeIdentity()
	if err != nil {
		t.Fatal(err)
	}
	pub := identPub(t, ident)
	priv := identPriv(t, ident)
	cert, err := identity.IssueAdmissionCert(identity.AdmissionCert{
		SubjectPubKey: ident.SignPublic,
		IssuedAt:      time.Now().Add(-time.Minute).Unix(),
		ExpiresAt:     time.Now().Add(time.Hour).Unix(),
	}, rootPriv)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	artifact := []byte("not-a-real-wasm-but-hash-bound")
	artifactPath := filepath.Join(dir, "plugin.wasm")
	if err := os.WriteFile(artifactPath, artifact, 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(artifact)
	manifest := &pb.PluginManifest{
		PluginId: "echo", Name: "Echo", Version: "0.1.0",
		RuntimeType:    pb.RuntimeType_RUNTIME_WASM_SANDBOX,
		ProtocolIds:    []string{"/pub/" + PublisherKeyPrefix(pub) + "/echo/0.1.0/echo"},
		ArtifactSha256: hex.EncodeToString(sum[:]), ArtifactSize: uint64(len(artifact)),
		PublisherPubkey: pub, AdmissionCert: cert,
	}
	if err := SignPluginManifestCommunity(manifest, priv); err != nil {
		t.Fatal(err)
	}
	raw, err := MarshalManifestJSON(manifest)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	mgrDir := t.TempDir()
	mgr, err := NewManager(mgrDir, trust)
	if err != nil {
		t.Fatal(err)
	}
	rec, err := mgr.InstallPlugin(context.Background(), dir, []pb.Capability{{Type: CapNetDial, Scope: "/pub/"}})
	if err != nil {
		t.Fatalf("install community plugin: %v", err)
	}
	if rec.TrustTier != pb.TrustTier_TRUST_TIER_COMMUNITY {
		t.Fatalf("tier = %v", rec.TrustTier)
	}
	// Records and grants must survive a manager restart.
	reloaded, err := NewManager(mgrDir, trust)
	if err != nil {
		t.Fatalf("reload manager: %v", err)
	}
	gotRec, ok := reloaded.Get("echo")
	if !ok || gotRec.GetVersion() != "0.1.0" {
		t.Fatalf("reloaded record missing: %+v", gotRec)
	}
	if err := reloaded.Guard().Authorize("echo", CapNetDial, "/pub/anything"); err != nil {
		t.Fatalf("reloaded capability grant lost: %v", err)
	}
	// Starting must reject the invalid WASM payload.
	if err := mgr.StartPlugin(context.Background(), "echo"); err == nil {
		t.Fatal("invalid wasm should fail to start")
	}
	// A community manifest claiming an official protocol must be rejected at install.
	bad := &pb.PluginManifest{
		PluginId: "evil", Name: "Evil", Version: "0.1.0",
		RuntimeType:    pb.RuntimeType_RUNTIME_WASM_SANDBOX,
		ProtocolIds:    []string{"/salp/official/im/1.0"},
		ArtifactSha256: hex.EncodeToString(sum[:]), ArtifactSize: uint64(len(artifact)),
		PublisherPubkey: pub, AdmissionCert: cert,
	}
	if err := SignPluginManifestCommunity(bad, priv); err != nil {
		t.Fatal(err)
	}
	badDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(badDir, "plugin.wasm"), artifact, 0o600)
	badRaw, _ := MarshalManifestJSON(bad)
	_ = os.WriteFile(filepath.Join(badDir, "manifest.json"), badRaw, 0o600)
	if _, err := mgr.InstallPlugin(context.Background(), badDir, nil); !errors.Is(err, ErrNamespaceViolation) {
		t.Fatalf("expected namespace violation, got %v", err)
	}
}
