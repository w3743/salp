//go:build auditpoc

package ompagenttool

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/metacubex/wazero"
	"github.com/metacubex/wazero/imports/wasi_snapshot_preview1"
)

func TestDebugToolModule(t *testing.T) {
	b, err := os.ReadFile("tool.wasm")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	rt := wazero.NewRuntimeWithConfig(ctx, wazero.NewRuntimeConfigInterpreter().
		WithMemoryLimitPages(256).WithCloseOnContextDone(true))
	defer rt.Close(context.Background())
	if _, err := wasi_snapshot_preview1.Instantiate(ctx, rt); err != nil {
		t.Fatal(err)
	}
	compiled, err := rt.CompileModule(ctx, b)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	start := time.Now()
	mod, err := rt.InstantiateModule(ctx, compiled, wazero.NewModuleConfig().WithStartFunctions())
	t.Logf("instantiate elapsed=%v err=%v", time.Since(start).Round(10*time.Millisecond), err)
	if err != nil {
		return
	}
	alloc := mod.ExportedFunction("salp_alloc")
	if alloc == nil {
		t.Fatal("no alloc export")
	}
	p, err := alloc.Call(ctx, 8)
	t.Logf("alloc.Call p=%v err=%v", p, err)
}
