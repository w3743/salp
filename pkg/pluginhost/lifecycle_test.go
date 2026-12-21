package pluginhost

import (
	"context"
	"errors"
	"testing"

	"github.com/w3743/salp/pkg/identity"
	"github.com/w3743/salp/pkg/pluginhost/pb"
	"github.com/w3743/salp/pkg/transport"
)

func TestCapabilityGuardGrantReplaceRevokeAndNamespace(t *testing.T) {
	g := NewCapabilityGuard()
	const id = "app-album"

	if err := g.Grant(id, []*pb.Capability{
		{Type: CapNetDial, Scope: "/salp/official/im/"},
		{Type: CapKVRW, Scope: "album:*"},
	}); err != nil {
		t.Fatalf("Grant: %v", err)
	}
	if err := g.Authorize(id, CapNetDial, "/salp/official/im/1.0"); err != nil {
		t.Fatalf("expected prefix match authorized: %v", err)
	}
	if err := g.Authorize(id, CapNetDial, "/salp/official/drive/1.0"); !errors.Is(err, ErrCapabilityDenied) {
		t.Fatalf("expected out-of-scope protocol denied, got %v", err)
	}
	if err := g.Authorize(id, CapKVRW, "album:photos"); err != nil {
		t.Fatalf("expected wildcard KV scope authorized: %v", err)
	}

	// Untrusted tier cannot claim official namespace even if granted dial scope.
	if err := g.CheckProtocol(id, pb.TrustTier_TRUST_TIER_COMMUNITY, nil, CapNetDial, "/salp/official/im/1.0"); !errors.Is(err, ErrNamespaceViolation) {
		t.Fatalf("expected ErrNamespaceViolation for untrusted official namespace, got %v", err)
	}

	// Re-grant replaces previous set cleanly.
	if err := g.Grant(id, []*pb.Capability{{Type: CapKVRW, Scope: "album:meta"}}); err != nil {
		t.Fatalf("re-Grant: %v", err)
	}
	if err := g.Authorize(id, CapNetDial, "/salp/official/im/1.0"); !errors.Is(err, ErrCapabilityDenied) {
		t.Fatalf("expected previous grant replaced, got %v", err)
	}

	// Revoke removes all capabilities immediately.
	g.Revoke(id)
	if len(g.Capabilities(id)) != 0 {
		t.Fatalf("expected 0 capabilities after revoke, got %+v", g.Capabilities(id))
	}
	if err := g.Authorize(id, CapKVRW, "album:meta"); !errors.Is(err, ErrCapabilityDenied) {
		t.Fatalf("expected denied after revoke, got %v", err)
	}
}

func TestManagerDisableAndRemoveLifecycle(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	mgr, err := NewManager(dir, identity.NewTrustStore())
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	mux := &fakeMux{handlers: make(map[string]transport.StreamHandler)}
	if err := mgr.ConfigureRuntime(nil, mux, nil, nil); err != nil {
		t.Fatalf("ConfigureRuntime: %v", err)
	}

	const protoID = "/salp/official/demo-life/1.0"
	demo := &demoBuiltin{
		manifest: &pb.PluginManifest{
			PluginId:       "demo-life",
			Name:           "Demo Life",
			Version:        "0.0.1",
			RuntimeType:    pb.RuntimeType_RUNTIME_BUILTIN,
			ProtocolIds:    []string{protoID},
			Capabilities:   []*pb.Capability{{Type: CapNetListen, Scope: protoID}},
			MinCoreVersion: DefaultMinCoreVersion,
		},
	}
	if err := mgr.RegisterBuiltin(demo); err != nil {
		t.Fatalf("RegisterBuiltin: %v", err)
	}
	if err := mgr.StartPlugin(ctx, "demo-life"); err != nil {
		t.Fatalf("StartPlugin: %v", err)
	}
	if mux.handlers[protoID] == nil {
		t.Fatal("expected protocol registered after StartPlugin")
	}

	// Disabling must immediately unregister active protocol handler.
	if err := mgr.EnablePlugin("demo-life", false); err != nil {
		t.Fatalf("EnablePlugin(false): %v", err)
	}
	if mux.handlers[protoID] != nil {
		t.Fatal("expected protocol unregistered after EnablePlugin(false)")
	}

	// Removing deletes record, revokes grants, and persists across reload.
	if err := mgr.RemovePlugin(ctx, "demo-life"); err != nil {
		t.Fatalf("RemovePlugin: %v", err)
	}
	if _, ok := mgr.Get("demo-life"); ok {
		t.Fatal("expected plugin removed from manager")
	}
	if len(mgr.Guard().Capabilities("demo-life")) != 0 {
		t.Fatal("expected capabilities revoked on removal")
	}
	reloaded, err := NewManager(dir, identity.NewTrustStore())
	if err != nil {
		t.Fatalf("reload NewManager: %v", err)
	}
	if _, ok := reloaded.Get("demo-life"); ok {
		t.Fatal("expected plugin removal persisted across reload")
	}
}
