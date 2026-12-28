package pluginhost

// SALP-M16 item 2 (guard-layer Enabled fallback): every LocalCoreHost entry
// dispatch must consult the live plugin enabled state, so a disabled plugin
// is refused even when a captured host or a residual stream outlives the
// EnablePlugin(false) decision. These tests promote the deferred
// poc/pluginhost-slice TestDisabledPluginStillServesInbound check to the
// guard layer with the inverted (fixed) assertion.

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/w3743/salp/pkg/identity"
	"github.com/w3743/salp/pkg/pluginhost/pb"
	"github.com/w3743/salp/pkg/transport"
)

// m16Stream is a minimal transport.Stream over a net.Pipe end.
type m16Stream struct{ net.Conn }

func (s *m16Stream) ProtocolID() string { return "/m16/test" }
func (s *m16Stream) PeerID() string     { return "m16-peer" }

// m16Mux hands out fresh pipe streams on every OpenStream.
type m16Mux struct {
	handlers map[string]transport.StreamHandler
}

func (m *m16Mux) OpenStream(_ context.Context, _, _ string) (transport.Stream, error) {
	c, _ := net.Pipe()
	return &m16Stream{Conn: c}, nil
}
func (m *m16Mux) RegisterProtocol(id string, h transport.StreamHandler) error {
	m.handlers[id] = h
	return nil
}
func (m *m16Mux) UnregisterProtocol(id string) { delete(m.handlers, id) }
func (m *m16Mux) Close() error                 { return nil }

func TestM16DisabledPluginRefusedAtEveryHostEntry(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ident, err := identity.GenerateNodeIdentity()
	if err != nil {
		t.Fatal(err)
	}
	guard := NewCapabilityGuard()
	if err := guard.Grant("m16-unit", []*pb.Capability{{Type: CapKVRW, Scope: "m16-unit:*"}}); err != nil {
		t.Fatal(err)
	}
	host := NewLocalCoreHost("m16-unit", pb.TrustTier_TRUST_TIER_COMMUNITY, pub, guard)
	host.Identity = ident
	enabled := true
	host.EnabledFunc = func() bool { return enabled }
	ctx := context.Background()

	// Enabled mode reaches the deeper layers (proves the guard does not
	// shadow normal dispatch).
	if err := host.KVPut(ctx, "k", []byte("v")); err != nil {
		t.Fatalf("enabled KVPut: %v", err)
	}
	if _, err := host.StreamRead(ctx, 99, make([]byte, 4)); err == nil ||
		!strings.Contains(err.Error(), "unknown stream handle 99") {
		t.Fatalf("enabled StreamRead expected unknown-handle error, got %v", err)
	}

	// Disabled mode: every CoreHost entry must be refused with the disabled
	// error, before any deeper-layer logic (identity, mux, mailbox, UI,
	// stream-handle or JSON parsing) runs.
	enabled = false
	verdicts := []struct {
		name string
		err  error
	}{
		{"SelfIdentity", func() error { _, _, e := host.SelfIdentity(ctx); return e }()},
		{"VerifyPeer", func() error { _, e := host.VerifyPeer(ctx, "p", nil); return e }()},
		{"DialStream", func() error { _, e := host.DialStream(ctx, "p", "/m16/test", ""); return e }()},
		{"StreamRead", func() error { _, e := host.StreamRead(ctx, 99, make([]byte, 4)); return e }()},
		{"StreamWrite", func() error { _, e := host.StreamWrite(ctx, 99, []byte("x")); return e }()},
		{"StreamClose", func() error { return host.StreamClose(ctx, 99) }()},
		{"MailboxPut", func() error { return host.MailboxPut(ctx, nil) }()},
		{"MailboxPull", func() error { _, e := host.MailboxPull(ctx, "/m16/test", "", 1); return e }()},
		{"KVGet", func() error { _, _, e := host.KVGet(ctx, "k"); return e }()},
		{"KVPut", func() error { return host.KVPut(ctx, "k", []byte("v")) }()},
		{"KVDelete", func() error { return host.KVDelete(ctx, "k") }()},
		{"UIRespond", func() error { return host.UIRespond(ctx, 1, 200, nil) }()},
	}
	for _, v := range verdicts {
		if v.err == nil {
			t.Errorf("%s: disabled plugin call was accepted", v.name)
			continue
		}
		if !strings.Contains(v.err.Error(), `"m16-unit" disabled`) {
			t.Errorf("%s: expected disabled refusal, got %v", v.name, v.err)
		}
	}

	// The guard is not latched: re-enabling restores normal dispatch.
	enabled = true
	if err := host.KVPut(ctx, "k2", []byte("v")); err != nil {
		t.Fatalf("re-enabled KVPut: %v", err)
	}
}

func TestM16ManagerDisabledPluginRefusesResidualStreams(t *testing.T) {
	ctx := context.Background()
	rootPub, rootPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	trust := identity.NewTrustStore(rootPub)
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

	// Minimal valid wasm module: the empty module (header only) is enough
	// for Validate/Instantiate; the test drives the host directly.
	artifact := []byte{0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00}
	sum := sha256.Sum256(artifact)
	protocol := "/pub/" + PublisherKeyPrefix(pub) + "/m16/0.1.0/echo"
	manifest := &pb.PluginManifest{
		PluginId: "m16-demo", Name: "M16 Demo", Version: "0.1.0",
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
	pkgDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(pkgDir, "manifest.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pkgDir, "plugin.wasm"), artifact, 0o600); err != nil {
		t.Fatal(err)
	}

	mgr, err := NewManager(t.TempDir(), trust)
	if err != nil {
		t.Fatal(err)
	}
	if err := mgr.ConfigureRuntime(ident, &m16Mux{handlers: make(map[string]transport.StreamHandler)}, nil, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.InstallPlugin(ctx, pkgDir, []pb.Capability{
		{Type: CapNetDial, Scope: protocol},
		{Type: CapKVRW, Scope: "m16-demo:*"},
	}); err != nil {
		t.Fatalf("InstallPlugin: %v", err)
	}
	if err := mgr.StartPlugin(ctx, "m16-demo"); err != nil {
		t.Fatalf("StartPlugin: %v", err)
	}
	host, ok := mgr.pluginHosts["m16-demo"]
	if !ok || host.EnabledFunc == nil {
		t.Fatal("expected manager-wired host with EnabledFunc after StartPlugin")
	}

	// Residual stream opened while enabled.
	handle, err := host.DialStream(ctx, "m16-peer", protocol, "")
	if err != nil {
		t.Fatalf("DialStream: %v", err)
	}

	// Disable: the record flips, the runtime tears down — and the residual
	// stream plus every other entry of the captured host must be refused.
	if err := mgr.EnablePlugin("m16-demo", false); err != nil {
		t.Fatalf("EnablePlugin(false): %v", err)
	}
	if _, err := host.StreamRead(ctx, handle, make([]byte, 4)); err == nil ||
		!strings.Contains(err.Error(), "disabled") {
		t.Fatalf("residual stream after disable: got %v", err)
	}
	if err := host.KVPut(ctx, "k", []byte("v")); err == nil ||
		!strings.Contains(err.Error(), "disabled") {
		t.Fatalf("KVPut after disable: got %v", err)
	}
	if err := mgr.StartPlugin(ctx, "m16-demo"); err == nil ||
		!strings.Contains(err.Error(), "disabled") {
		t.Fatalf("StartPlugin while disabled: got %v", err)
	}
	if _, ok := mgr.pluginHosts["m16-demo"]; ok {
		t.Fatal("expected host dropped from pluginHosts on disable")
	}

	// Re-enable + restart wires a fresh host; the pre-disable host's guard
	// reads live state and is not latched.
	if err := mgr.EnablePlugin("m16-demo", true); err != nil {
		t.Fatalf("EnablePlugin(true): %v", err)
	}
	if err := mgr.StartPlugin(ctx, "m16-demo"); err != nil {
		t.Fatalf("StartPlugin after re-enable: %v", err)
	}
	host2, ok := mgr.pluginHosts["m16-demo"]
	if !ok || host2 == host {
		t.Fatal("expected a fresh host instance after restart")
	}
	if err := host.KVPut(ctx, "k", []byte("v")); err != nil {
		t.Fatalf("pre-disable host after re-enable (guard must not latch): %v", err)
	}

	// Removal drops the host tracking.
	if err := mgr.RemovePlugin(ctx, "m16-demo"); err != nil {
		t.Fatalf("RemovePlugin: %v", err)
	}
	if _, ok := mgr.pluginHosts["m16-demo"]; ok {
		t.Fatal("expected host dropped from pluginHosts on removal")
	}
}
