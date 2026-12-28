package pluginhost

// SALP-M3 item 3 (#113 deferred; now documented in the corehost.go and
// capabilities.go godoc): pin the KV volatility semantics the docs state —
// KV values die with the host instance (every StartPlugin builds a new
// one), guard grants (numeric quota limits) persist across manager
// restarts, and the usage counter resets to zero.

import (
	"bytes"
	"context"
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
	"github.com/w3743/salp/pkg/pluginhost/pb"
	"github.com/w3743/salp/pkg/transport"
)

// kvVolatilitySetup installs a minimal WASM plugin package on disk and
// returns the directories plus a trust store ready for NewManager.
func kvVolatilitySetup(t *testing.T) (mgrDir, pkgDir string, trust *identity.TrustStore, protocol string) {
	t.Helper()
	rootPub, rootPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	trust = identity.NewTrustStore(rootPub)
	ident, err := identity.GenerateNodeIdentity()
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ident.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	priv, err := ident.PrivateKey()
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
	artifact := []byte{0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00}
	sum := sha256.Sum256(artifact)
	protocol = "/pub/" + PublisherKeyPrefix(pub) + "/kv/0.1.0/echo"
	manifest := &pb.PluginManifest{
		PluginId: "kv-vol", Name: "KV Volatility", Version: "0.1.0",
		RuntimeType:     pb.RuntimeType_RUNTIME_WASM_SANDBOX,
		ProtocolIds:     []string{protocol},
		ArtifactSha256:  hex.EncodeToString(sum[:]),
		ArtifactSize:    uint64(len(artifact)),
		PublisherPubkey: pub,
		AdmissionCert:   cert,
	}
	if err := SignPluginManifestCommunity(manifest, priv); err != nil {
		t.Fatal(err)
	}
	raw, err := MarshalManifestJSON(manifest)
	if err != nil {
		t.Fatal(err)
	}
	pkgDir = t.TempDir()
	if err := os.WriteFile(filepath.Join(pkgDir, "manifest.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pkgDir, "plugin.wasm"), artifact, 0o600); err != nil {
		t.Fatal(err)
	}
	mgrDir = t.TempDir()
	return mgrDir, pkgDir, trust, protocol
}

func TestKVValuesVolatileAcrossPluginRestart(t *testing.T) {
	ctx := context.Background()
	mgrDir, pkgDir, trust, _ := kvVolatilitySetup(t)
	mgr, err := NewManager(mgrDir, trust)
	if err != nil {
		t.Fatal(err)
	}
	if err := mgr.ConfigureRuntime(nil, &m16Mux{handlers: make(map[string]transport.StreamHandler)}, nil, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.InstallPlugin(ctx, pkgDir, []pb.Capability{{Type: CapKVRW, Scope: "kv-vol:*"}}); err != nil {
		t.Fatalf("InstallPlugin: %v", err)
	}
	if err := mgr.StartPlugin(ctx, "kv-vol"); err != nil {
		t.Fatalf("StartPlugin: %v", err)
	}
	host, ok := mgr.pluginHosts["kv-vol"]
	if !ok {
		t.Fatal("host not tracked")
	}
	if err := host.KVPut(ctx, "k", []byte("v")); err != nil {
		t.Fatalf("KVPut: %v", err)
	}
	if _, found, err := host.KVGet(ctx, "k"); err != nil || !found {
		t.Fatalf("baseline KVGet: found=%v err=%v", found, err)
	}

	// Stop/start builds a fresh host: the KV value is gone (volatile).
	if err := mgr.StopPlugin(ctx, "kv-vol"); err != nil {
		t.Fatalf("StopPlugin: %v", err)
	}
	if err := mgr.StartPlugin(ctx, "kv-vol"); err != nil {
		t.Fatalf("StartPlugin: %v", err)
	}
	host2, ok := mgr.pluginHosts["kv-vol"]
	if !ok || host2 == host {
		t.Fatal("expected a fresh host instance after restart")
	}
	if _, found, err := host2.KVGet(ctx, "k"); err != nil || found {
		t.Fatalf("KV must be volatile across stop/start: found=%v err=%v", found, err)
	}
	// The grant itself persists on the same manager.
	if err := mgr.Guard().Authorize("kv-vol", CapKVRW, "kv-vol:whatever"); err != nil {
		t.Fatalf("grant lost after restart: %v", err)
	}
}

func TestNumericQuotaUsageVolatileAcrossManagerRestart(t *testing.T) {
	ctx := context.Background()
	mgrDir, pkgDir, trust, _ := kvVolatilitySetup(t)
	mgr1, err := NewManager(mgrDir, trust)
	if err != nil {
		t.Fatal(err)
	}
	if err := mgr1.ConfigureRuntime(nil, &m16Mux{handlers: make(map[string]transport.StreamHandler)}, nil, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr1.InstallPlugin(ctx, pkgDir, []pb.Capability{{Type: CapKVRW, Scope: "64"}}); err != nil {
		t.Fatalf("InstallPlugin: %v", err)
	}
	if err := mgr1.StartPlugin(ctx, "kv-vol"); err != nil {
		t.Fatalf("StartPlugin: %v", err)
	}
	host1, ok := mgr1.pluginHosts["kv-vol"]
	if !ok {
		t.Fatal("host not tracked")
	}
	if err := host1.KVPut(ctx, "k", bytes.Repeat([]byte("a"), 40)); err != nil {
		t.Fatalf("KVPut: %v", err)
	}
	if u := mgr1.Guard().Usage("kv-vol", CapKVRW); u != 40 {
		t.Fatalf("usage = %d, want 40", u)
	}

	// A second manager on the same dir replays the persisted grant (limit)
	// but the usage counter is volatile (resets to zero).
	mgr2, err := NewManager(mgrDir, trust)
	if err != nil {
		t.Fatal(err)
	}
	if err := mgr2.ConfigureRuntime(nil, &m16Mux{handlers: make(map[string]transport.StreamHandler)}, nil, nil); err != nil {
		t.Fatal(err)
	}
	if q := mgr2.Guard().NumericQuota("kv-vol", CapKVRW); q != 64 {
		t.Fatalf("persisted numeric quota = %d, want 64", q)
	}
	if u := mgr2.Guard().Usage("kv-vol", CapKVRW); u != 0 {
		t.Fatalf("usage must be volatile across manager restart, got %d", u)
	}
	if err := mgr2.StartPlugin(ctx, "kv-vol"); err != nil {
		t.Fatalf("StartPlugin on reloaded manager: %v", err)
	}
	host2, ok := mgr2.pluginHosts["kv-vol"]
	if !ok {
		t.Fatal("host not tracked on reloaded manager")
	}
	// The quota is re-spendable from zero up to the persisted limit.
	if err := host2.KVPut(ctx, "k2", bytes.Repeat([]byte("b"), 64)); err != nil {
		t.Fatalf("re-spend to limit: %v", err)
	}
	if err := host2.KVPut(ctx, "k3", []byte("c")); err == nil || !errors.Is(err, ErrQuotaDenied) {
		t.Fatalf("charge beyond persisted limit accepted: %v", err)
	}
}
