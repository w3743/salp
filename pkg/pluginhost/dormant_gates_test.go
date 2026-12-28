package pluginhost

// REPORT-4 F4/F5 dormant arming (DORMANT-POLICY "arm before wire"): the CAS
// write path and the native IPC handler path carry the same Enabled gate as
// LocalCoreHost entries while both subsystems are dormant (zero production
// callers), so wiring cannot regress the M16 disable semantics.

import (
	"context"
	"net"
	"strings"
	"testing"

	"github.com/w3743/salp/pkg/pluginhost/pb"
)

type r4FakeCAS struct{ puts int }

func (c *r4FakeCAS) Put(data []byte) (string, error) {
	c.puts++
	return string(data), nil
}

func TestDormantCASPutEnabledGate(t *testing.T) {
	ctx := context.Background()
	mgrDir, pkgDir, trust, _ := kvVolatilitySetup(t)
	mgr, err := NewManager(mgrDir, trust)
	if err != nil {
		t.Fatal(err)
	}
	cs := &r4FakeCAS{}
	mgr.SetCASStore(cs)
	if _, err := mgr.InstallPlugin(ctx, pkgDir, []pb.Capability{{Type: CapCASRW, Scope: "*"}}); err != nil {
		t.Fatalf("InstallPlugin: %v", err)
	}
	// Enabled: the write flows through the grant to the store.
	if _, err := mgr.CASPut("kv-vol", []byte("data")); err != nil {
		t.Fatalf("enabled CASPut: %v", err)
	}
	if cs.puts != 1 {
		t.Fatalf("store puts = %d, want 1", cs.puts)
	}
	// Disabled: the gate refuses before the store (M16 equivalent).
	if err := mgr.EnablePlugin("kv-vol", false); err != nil {
		t.Fatalf("EnablePlugin(false): %v", err)
	}
	if _, err := mgr.CASPut("kv-vol", []byte("data")); err == nil ||
		!strings.Contains(err.Error(), "disabled") {
		t.Fatalf("disabled CASPut: got %v", err)
	}
	if cs.puts != 1 {
		t.Fatal("disabled CASPut reached the store")
	}
	// Re-enabled: flows again.
	if err := mgr.EnablePlugin("kv-vol", true); err != nil {
		t.Fatalf("EnablePlugin(true): %v", err)
	}
	if _, err := mgr.CASPut("kv-vol", []byte("data")); err != nil {
		t.Fatalf("re-enabled CASPut: %v", err)
	}
}

func TestDormantIPCHandlerEnabledGate(t *testing.T) {
	ctx := context.Background()
	mgrDir, pkgDir, trust, _ := kvVolatilitySetup(t)
	mgr, err := NewManager(mgrDir, trust)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.InstallPlugin(ctx, pkgDir, nil); err != nil {
		t.Fatalf("InstallPlugin: %v", err)
	}
	calls := 0
	h := mgr.GuardIPCHandler("kv-vol", func(_ context.Context, _ net.Conn) error {
		calls++
		return nil
	})
	// Enabled: the wrapped handler serves the connection.
	if err := h(ctx, nil); err != nil || calls != 1 {
		t.Fatalf("enabled handler: calls=%d err=%v", calls, err)
	}
	// Disabled: the per-connection gate refuses before the handler.
	if err := mgr.EnablePlugin("kv-vol", false); err != nil {
		t.Fatalf("EnablePlugin(false): %v", err)
	}
	if err := h(ctx, nil); err == nil || !strings.Contains(err.Error(), "disabled") {
		t.Fatalf("disabled handler accepted: %v", err)
	}
	if calls != 1 {
		t.Fatal("disabled connection reached the handler")
	}
	// Re-enabled: serves again.
	if err := mgr.EnablePlugin("kv-vol", true); err != nil {
		t.Fatalf("EnablePlugin(true): %v", err)
	}
	if err := h(ctx, nil); err != nil || calls != 2 {
		t.Fatalf("re-enabled handler: calls=%d err=%v", calls, err)
	}
}
