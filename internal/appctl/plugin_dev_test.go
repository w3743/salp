package appctl

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protojson"

	"github.com/w3743/salp/pkg/identity"
	"github.com/w3743/salp/pkg/pluginhost"
	"github.com/w3743/salp/pkg/pluginhost/pb"
	"github.com/w3743/salp/pkg/sealer"
	"github.com/w3743/salp/pkg/updater"
)

func TestPluginPackAndOfficialSigning(t *testing.T) {
	tmp := t.TempDir()
	dataDir := filepath.Join(tmp, "data")
	pluginDir := filepath.Join(tmp, "plugin")
	if err := os.MkdirAll(filepath.Join(dataDir, "identity"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(pluginDir, 0o755); err != nil {
		t.Fatal(err)
	}
	seal, err := sealer.NewPlatformSealer(sealer.SealerConfig{Dir: filepath.Join(dataDir, "sealer")})
	if err != nil {
		t.Fatal(err)
	}
	ident, err := identity.LoadOrInitIdentity(seal, filepath.Join(dataDir, "identity"))
	if err != nil {
		t.Fatal(err)
	}
	rootPub, rootPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := identity.IssueAdmissionCert(identity.AdmissionCert{
		SubjectPubKey: ident.SignPublic,
		IssuedAt:      time.Now().Add(-time.Minute).Unix(),
		ExpiresAt:     time.Now().Add(time.Hour).Unix(),
	}, rootPriv)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dataDir, "identity", "admission.cert"), cert, 0o600); err != nil {
		t.Fatal(err)
	}
	artifactPath := filepath.Join(pluginDir, "echo.wasm")
	if err := os.WriteFile(artifactPath, []byte("fake-wasm-artifact"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SALP_DATA_DIR", dataDir)
	protocol := "/pub/" + pluginhost.PublisherKeyPrefix(identPub(t, ident)) + "/echo/0.1.0/echo"
	if err := pluginPack([]string{"--artifact=" + artifactPath, "--id=echo", "--name=echo", "--protocol=" + protocol, pluginDir}); err != nil {
		t.Fatalf("pluginPack: %v", err)
	}
	raw, err := os.ReadFile(filepath.Join(pluginDir, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	manifest, err := pluginhost.UnmarshalManifestJSON(raw)
	if err != nil {
		t.Fatal(err)
	}
	trust := identity.NewTrustStore(rootPub)
	tier, err := pluginhost.VerifyPluginPackage(manifest, artifactPath, trust)
	if err != nil || tier != pb.TrustTier_TRUST_TIER_COMMUNITY {
		t.Fatalf("verify packed manifest: tier=%v err=%v", tier, err)
	}

	// Official signing with 2 of 3 roots must verify as OFFICIAL.
	official := &pb.PluginManifest{
		PluginId: "im", Name: "IM", Version: "1.0.0",
		RuntimeType: pb.RuntimeType_RUNTIME_BUILTIN,
		ProtocolIds: []string{"/salp/official/im/1.0"},
	}
	officialPath := filepath.Join(tmp, "official.json")
	officialRaw, _ := pluginhost.MarshalManifestJSON(official)
	if err := os.WriteFile(officialPath, officialRaw, 0o644); err != nil {
		t.Fatal(err)
	}
	var keys []string
	var roots []string
	for i := 0; i < 3; i++ {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		roots = append(roots, base64.RawURLEncoding.EncodeToString(pub))
		if i < 2 {
			keys = append(keys, "--key="+hex.EncodeToString(priv.Seed()))
		}
	}
	signArgs := append([]string{officialPath}, keys...)
	if err := pluginOfficialSign(signArgs); err != nil {
		t.Fatalf("official sign: %v", err)
	}
	var verifyArgs []string
	verifyArgs = append(verifyArgs, officialPath)
	for _, r := range roots {
		verifyArgs = append(verifyArgs, "--root="+r)
	}
	if err := pluginOfficialVerify(verifyArgs); err != nil {
		t.Fatalf("official verify: %v", err)
	}
}

func identPub(t *testing.T, ident *identity.NodeIdentity) []byte {
	t.Helper()
	pub, err := ident.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	return pub
}

func TestPluginPublishUploadsChunksAndIndexEntry(t *testing.T) {
	tmp := t.TempDir()
	dataDir := filepath.Join(tmp, "data")
	pluginDir := filepath.Join(tmp, "plugin")
	if err := os.MkdirAll(filepath.Join(dataDir, "identity"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(pluginDir, 0o755); err != nil {
		t.Fatal(err)
	}
	seal, err := sealer.NewPlatformSealer(sealer.SealerConfig{Dir: filepath.Join(dataDir, "sealer")})
	if err != nil {
		t.Fatal(err)
	}
	ident, err := identity.LoadOrInitIdentity(seal, filepath.Join(dataDir, "identity"))
	if err != nil {
		t.Fatal(err)
	}
	rootPub, rootPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := identity.IssueAdmissionCert(identity.AdmissionCert{
		SubjectPubKey: ident.SignPublic,
		IssuedAt:      time.Now().Add(-time.Minute).Unix(),
		ExpiresAt:     time.Now().Add(time.Hour).Unix(),
	}, rootPriv)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dataDir, "identity", "admission.cert"), cert, 0o600); err != nil {
		t.Fatal(err)
	}
	artifact := bytes.Repeat([]byte("salp-plugin-artifact"), 50000) // multiple chunks
	artifactPath := filepath.Join(pluginDir, "echo.wasm")
	if err := os.WriteFile(artifactPath, artifact, 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SALP_DATA_DIR", dataDir)
	protocol := "/pub/" + pluginhost.PublisherKeyPrefix(identPub(t, ident)) + "/echo/0.1.0/echo"
	if err := pluginPack([]string{"--artifact=" + artifactPath, "--id=echo", "--name=echo", "--protocol=" + protocol, pluginDir}); err != nil {
		t.Fatalf("pack: %v", err)
	}

	var mu sync.Mutex
	chunks := make(map[string][]byte)
	var merged []byte
	var csrfSeen []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		defer mu.Unlock()
		csrfSeen = append(csrfSeen, r.Header.Get("X-Salp-CSRF"))
		switch {
		case strings.HasPrefix(r.URL.Path, "/api/chunks/"):
			chunks[strings.TrimPrefix(r.URL.Path, "/api/chunks/")] = body
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true}`))
		case r.URL.Path == "/api/community-index/merge":
			merged = body
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	t.Setenv("SALP_API", srv.URL)
	t.Setenv("SALP_CSRF", "csrf-test")
	if err := pluginPublish([]string{pluginDir}); err != nil {
		t.Fatalf("publish: %v", err)
	}
	expected := updater.SplitArtifact(artifact, 1<<20)
	mu.Lock()
	defer mu.Unlock()
	if len(chunks) != len(expected) {
		t.Fatalf("uploaded chunks = %d want %d", len(chunks), len(expected))
	}
	for _, h := range expected {
		if len(chunks[h]) == 0 {
			t.Fatalf("missing chunk %s", h)
		}
	}
	for _, h := range csrfSeen {
		if h != "csrf-test" {
			t.Fatalf("csrf header = %q", h)
		}
	}
	entry := &pb.CommunityIndexEntry{}
	if err := protojson.Unmarshal(merged, entry); err != nil {
		t.Fatalf("decode merged entry: %v", err)
	}
	guard := updater.NewCommunityGuard(identity.NewTrustStore(rootPub), updater.CommunityLimits{})
	if err := guard.Validate(entry, time.Now()); err != nil {
		t.Fatalf("published entry failed validation: %v", err)
	}
	if entry.GetManifest().GetArtifactSha256() != expectedHash(artifact) {
		t.Fatal("published manifest artifact hash mismatch")
	}
}

func expectedHash(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func TestPluginRevokeSignsAndBroadcasts(t *testing.T) {
	tmp := t.TempDir()
	dataDir := filepath.Join(tmp, "data")
	pluginDir := filepath.Join(tmp, "plugin")
	if err := os.MkdirAll(filepath.Join(dataDir, "identity"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(pluginDir, 0o755); err != nil {
		t.Fatal(err)
	}
	seal, err := sealer.NewPlatformSealer(sealer.SealerConfig{Dir: filepath.Join(dataDir, "sealer")})
	if err != nil {
		t.Fatal(err)
	}
	ident, err := identity.LoadOrInitIdentity(seal, filepath.Join(dataDir, "identity"))
	if err != nil {
		t.Fatal(err)
	}
	rootPub, rootPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := identity.IssueAdmissionCert(identity.AdmissionCert{
		SubjectPubKey: ident.SignPublic,
		IssuedAt:      time.Now().Add(-time.Minute).Unix(),
		ExpiresAt:     time.Now().Add(time.Hour).Unix(),
	}, rootPriv)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dataDir, "identity", "admission.cert"), cert, 0o600); err != nil {
		t.Fatal(err)
	}
	artifactPath := filepath.Join(pluginDir, "echo.wasm")
	if err := os.WriteFile(artifactPath, []byte("revoke-me-artifact"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SALP_DATA_DIR", dataDir)
	protocol := "/pub/" + pluginhost.PublisherKeyPrefix(identPub(t, ident)) + "/echo/0.1.0/echo"
	if err := pluginPack([]string{"--artifact=" + artifactPath, "--id=echo", "--name=echo", "--protocol=" + protocol, pluginDir}); err != nil {
		t.Fatalf("pack: %v", err)
	}
	var mu sync.Mutex
	var posted []byte
	var csrf string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		posted = body
		csrf = r.Header.Get("X-Salp-CSRF")
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()
	t.Setenv("SALP_API", srv.URL)
	t.Setenv("SALP_CSRF", "revoke-csrf")
	if err := pluginRevoke([]string{"echo", "0.1.0", "--dir=" + pluginDir}); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if csrf != "revoke-csrf" {
		t.Fatalf("csrf header = %q", csrf)
	}
	rec := &updater.PublisherRevocation{}
	if err := json.Unmarshal(posted, rec); err != nil {
		t.Fatalf("decode revocation: %v", err)
	}
	if err := updater.VerifyPublisherRevocation(rec, identity.NewTrustStore(rootPub), time.Now()); err != nil {
		t.Fatalf("revocation verify: %v", err)
	}
	if rec.PluginID != "echo" || rec.Version != "0.1.0" {
		t.Fatalf("revocation target = %s@%s", rec.PluginID, rec.Version)
	}
}

func TestOfficialSlotCLICommands(t *testing.T) {
	dir := t.TempDir()
	manifest := &pb.PluginManifest{
		PluginId: "officialdemo", Name: "Demo", Version: "1.0.0",
		RuntimeType: pb.RuntimeType_RUNTIME_WASM_SANDBOX,
		ProtocolIds: []string{"/salp/official/demo/1.0"},
	}
	raw, _ := pluginhost.MarshalManifestJSON(manifest)
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), raw, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "demo.wasm"), []byte("wasm"), 0o644); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var paths []string
	var csrf string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.URL.Path)
		csrf = r.Header.Get("X-Salp-CSRF")
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()
	t.Setenv("SALP_API", srv.URL)
	t.Setenv("SALP_CSRF", "slot-csrf")
	if err := pluginOfficialStage([]string{dir}); err != nil {
		t.Fatalf("stage: %v", err)
	}
	if err := pluginOfficialSlotAction("activate", []string{"officialdemo"}); err != nil {
		t.Fatalf("activate: %v", err)
	}
	if err := pluginOfficialSlotAction("rollback", []string{"officialdemo"}); err != nil {
		t.Fatalf("rollback: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	want := []string{"/api/official-plugin/stage", "/api/official-plugin/activate", "/api/official-plugin/rollback"}
	if len(paths) != len(want) {
		t.Fatalf("paths = %v", paths)
	}
	for i := range want {
		if paths[i] != want[i] {
			t.Fatalf("path[%d] = %q want %q", i, paths[i], want[i])
		}
	}
	if csrf != "slot-csrf" {
		t.Fatalf("csrf header = %q", csrf)
	}
}
