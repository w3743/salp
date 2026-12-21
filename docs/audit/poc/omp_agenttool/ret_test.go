//go:build auditpoc

package ompagenttool

import (
	"context"
	"os"
	"testing"

	"github.com/metacubex/wazero"
	"github.com/metacubex/wazero/imports/wasi_snapshot_preview1"
	"github.com/w3743/salp/pkg/pluginhost/wasm"
)

// TestSharedEngineSuccessPath: a plugin whose handler succeeds instantly —
// does DispatchHTTP report success or the proc_exit close error?
func TestSharedEngineSuccessPath(t *testing.T) {
	b, err := os.ReadFile("ret.wasm")
	if err != nil {
		t.Fatal(err)
	}
	eng, err := wasm.NewEngine(wasm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close(context.Background())
	if err := eng.Instantiate(context.Background(), "ret", b, stubHost2{}); err != nil {
		t.Fatal(err)
	}
	err = eng.DispatchHTTP(context.Background(), "ret", 7, "GET", "/", nil)
	t.Logf("DispatchHTTP on instantly-succeeding handler: err=%v", err)
	if err != nil {
		t.Logf("CONFIRMED: even a successful handler is reported as a trap (module closed by proc_exit)")
	}
}

// TestDefaultStartRunsGoRuntime: with the DEFAULT module config (no
// WithStartFunctions call), _start runs and the Go runtime initializes.
func TestDefaultStartRunsGoRuntime(t *testing.T) {
	b, err := os.ReadFile("tool.wasm")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	rt := wazero.NewRuntimeWithConfig(ctx, wazero.NewRuntimeConfigInterpreter().WithMemoryLimitPages(256))
	defer rt.Close(context.Background())
	if _, err := wasi_snapshot_preview1.Instantiate(ctx, rt); err != nil {
		t.Fatal(err)
	}
	compiled, err := rt.CompileModule(ctx, b)
	if err != nil {
		t.Fatal(err)
	}
	mod, err := rt.InstantiateModule(ctx, compiled, wazero.NewModuleConfig()) // default: runs _start
	if err != nil {
		t.Logf("instantiate err=%v", err)
	}
	alloc := mod.ExportedFunction("salp_alloc")
	p, aerr := alloc.Call(ctx, 8)
	t.Logf("default-config alloc.Call p=%v err=%v", p, aerr)
	echo := mod.ExportedFunction("echo")
	if echo != nil && aerr == nil && len(p) == 1 {
		out, eerr := echo.Call(ctx, p[0], 7)
		t.Logf("echo.Call out=%v err=%v", out, eerr)
	}
}

type stubHost2 struct{}

func (stubHost2) SelfIdentity(context.Context) (string, []byte, error) { return "p", nil, nil }
func (stubHost2) VerifyPeer(context.Context, string, []byte) (bool, error) {
	return true, nil
}
func (stubHost2) DialStream(context.Context, string, string, string) (uint64, error) {
	return 0, nil
}
func (stubHost2) StreamRead(context.Context, uint64, []byte) (int, error)  { return 0, nil }
func (stubHost2) StreamWrite(context.Context, uint64, []byte) (int, error) { return 0, nil }
func (stubHost2) StreamClose(context.Context, uint64) error                { return nil }
func (stubHost2) MailboxPut(context.Context, []byte) error                 { return nil }
func (stubHost2) MailboxPull(context.Context, string, string, int) ([]byte, error) {
	return nil, nil
}
func (stubHost2) KVGet(context.Context, string) ([]byte, bool, error)  { return nil, false, nil }
func (stubHost2) KVPut(context.Context, string, []byte) error          { return nil }
func (stubHost2) KVDelete(context.Context, string) error               { return nil }
func (stubHost2) UIRespond(context.Context, uint32, int, []byte) error { return nil }
