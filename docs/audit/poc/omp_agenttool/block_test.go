//go:build auditpoc

package ompagenttool

import (
	"context"
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/w3743/salp/pkg/pluginhost/wasm"
)

func TestInvokeJSONBlockingMain(t *testing.T) {
	b, err := os.ReadFile("block.wasm")
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	out, err := wasm.InvokeJSON(context.Background(), b, "echo", json.RawMessage(`{"x":1}`))
	t.Logf("blocking-main InvokeJSON elapsed=%v out=%s err=%v", time.Since(start).Round(100*time.Millisecond), string(out), err)
}
