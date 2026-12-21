//go:build auditpoc

package ompagenttool

import (
	"context"
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/metacubex/wazero"
	"github.com/metacubex/wazero/imports/wasi_snapshot_preview1"
	"github.com/w3743/salp/pkg/pluginhost/wasm"
)

// TestReactorPattern: timer-keepalive + blocking main keeps the module alive;
// does InvokeJSON then work end-to-end?
func TestReactorPattern(t *testing.T) {
	b, err := os.ReadFile("reactor.wasm")
	if err != nil {
		t.Fatal(err)
	}
	// First: raw instantiate with default config — does it stay open?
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
	instDone := make(chan error, 1)
	go func() {
		_, err := rt.InstantiateModule(ctx, compiled, wazero.NewModuleConfig())
		instDone <- err
	}()
	select {
	case err := <-instDone:
		t.Logf("instantiate returned: err=%v", err)
	case <-time.After(2 * time.Second):
		t.Logf("instantiate BLOCKED (main blocking as expected) — module alive check via separate call below")
	}
	// Now the real question: InvokeJSON (clears _start!) — still broken?
	out, ierr := wasm.InvokeJSON(ctx, b, "echo", json.RawMessage(`{"x":1}`))
	t.Logf("InvokeJSON on reactor module: out=%s err=%v", string(out), ierr)
}
