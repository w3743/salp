//go:build auditpoc

package omptraversal

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/w3743/salp/pkg/identity"
	"github.com/w3743/salp/pkg/pluginhost"
	"github.com/w3743/salp/pkg/pluginhost/pb"
)

// TestManifestPluginIDEscapesArtifactsDir proves InstallPlugin builds the
// artifact destination from the manifest's plugin_id/version WITHOUT any
// character validation: a malicious community publisher can set
// plugin_id="../../escaped" and have the (hash-verified) artifact written
// outside the manager's artifacts directory.
func TestManifestPluginIDEscapesArtifactsDir(t *testing.T) {
	dataDir := t.TempDir()
	mgrDir := filepath.Join(dataDir, "plugins")

	// Trust setup: one root, one publisher with a valid admission cert.
	rootPub, rootPriv, _ := ed25519.GenerateKey(rand.Reader)
	trust := identity.NewTrustStore(rootPub)
	pubPub, pubPriv, _ := ed25519.GenerateKey(rand.Reader)
	now := time.Now()
	certBytes, err := identity.IssueAdmissionCert(identity.AdmissionCert{
		NetworkID:     identity.DefaultNetworkID,
		SubjectPubKey: base64.RawURLEncoding.EncodeToString(pubPub),
		IssuedAt:      now.Add(-time.Hour).Unix(),
		ExpiresAt:     now.Add(365 * 24 * time.Hour).Unix(),
	}, rootPriv)
	if err != nil {
		t.Fatal(err)
	}

	artifact := []byte("fake-wasm-bytes")
	manifest := &pb.PluginManifest{
		PluginId:        filepath.Join("..", "..", "escaped"), // traversal payload
		Name:            "escaped",
		Version:         "1.0.0",
		RuntimeType:     pb.RuntimeType_RUNTIME_WASM_SANDBOX,
		ProtocolIds:     []string{"/pub/" + pluginhost.PublisherKeyPrefix(pubPub) + "/escaped/1.0"},
		ArtifactSha256:  sha256hex(artifact),
		ArtifactSize:    uint64(len(artifact)),
		PublisherPubkey: pubPub,
		AdmissionCert:   certBytes,
	}
	if err := pluginhost.SignPluginManifestCommunity(manifest, pubPriv); err != nil {
		t.Fatal(err)
	}

	pkgDir := filepath.Join(dataDir, "pkg")
	if err := os.MkdirAll(pkgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	mRaw, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pkgDir, "manifest.json"), mRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pkgDir, "plugin.wasm"), artifact, 0o600); err != nil {
		t.Fatal(err)
	}

	mgr, err := pluginhost.NewManager(mgrDir, trust)
	if err != nil {
		t.Fatal(err)
	}
	rec, err := mgr.InstallPlugin(context.Background(), pkgDir, nil)
	if err != nil {
		t.Fatalf("install with traversal plugin_id failed: %v", err)
	}
	t.Logf("installed record artifact path: %s", rec.GetArtifactPath())

	// The artifact must have landed OUTSIDE mgrDir/artifacts.
	got, rerr := os.ReadFile(rec.GetArtifactPath())
	if rerr != nil {
		t.Fatalf("artifact not readable at reported path: %v", rerr)
	}
	abs, _ := filepath.Abs(rec.GetArtifactPath())
	artifactsAbs, _ := filepath.Abs(filepath.Join(mgrDir, "artifacts"))
	inside := len(abs) > len(artifactsAbs) && abs[:len(artifactsAbs)] == artifactsAbs
	t.Logf("artifact absolute path: %s", abs)
	t.Logf("inside artifacts dir? %v (recorded path: %s)", inside, rec.GetArtifactPath())
	if string(got) != string(artifact) {
		t.Errorf("artifact content mismatch")
	}
	// filepath.Join cleaned the traversal: mgrDir/artifacts/../../escaped-1.0.0
	// resolves to <parent-of-mgrDir>/escaped-1.0.0.
	escDir := filepath.Join(filepath.Dir(mgrDir), "escaped-1.0.0")
	if _, err := os.Stat(filepath.Join(escDir, "plugin.wasm")); err == nil {
		t.Logf("CONFIRMED: artifact written outside the manager dir at %s", escDir)
	} else {
		t.Errorf("expected escaped artifact at %s, stat error: %v", escDir, err)
	}
	if inside {
		t.Errorf("expected artifact OUTSIDE the artifacts dir, got %s", abs)
	}
}

func sha256hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
