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

func instantiateVariant(t *testing.T, file string) {
	t.Helper()
	b, err := os.ReadFile(file)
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
		_, err := rt.InstantiateModule(ctx, compiled, wazero.NewModuleConfig())
		done <- err
	}()
	select {
	case err := <-done:
		t.Logf("%s: instantiate returned err=%v", file, err)
	case <-time.After(2500 * time.Millisecond):
		t.Logf("%s: instantiate BLOCKED >2.5s (start never returns)", file)
	}
}

func TestVariantMatrix(t *testing.T) {
	instantiateVariant(t, "spinmain.wasm")  // main spins forever
	instantiateVariant(t, "sleepmain.wasm") // main sleeps 1h (timer pending)
	instantiateVariant(t, "block.wasm")     // select{}
	instantiateVariant(t, "reactor.wasm")   // chan + ticker
	instantiateVariant(t, "tool.wasm")      // empty main (baseline)
}
