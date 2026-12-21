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

// TestBlockingMainInstantiate: does a select{} main block InstantiateModule?
func TestBlockingMainInstantiate(t *testing.T) {
	b, err := os.ReadFile("block.wasm")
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
	done := make(chan error, 1)
	go func() {
		_, err := rt.InstantiateModule(ctx, compiled, wazero.NewModuleConfig()) // default: runs _start
		done <- err
	}()
	select {
	case err := <-done:
		t.Logf("InstantiateModule with select{} main returned: err=%v", err)
	case <-time.After(3 * time.Second):
		t.Logf("InstantiateModule BLOCKED >3s with select{} main (start never returns)")
	}
}
