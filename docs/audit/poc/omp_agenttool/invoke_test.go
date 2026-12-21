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

// TestInvokeJSONOnGoWasip1Tool runs the WIRED agent-tool path (InvokeJSON,
// used by POST /api/plugins/invoke) against a textbook Go wasip1 tool module
// built with the documented pattern: salp_alloc + entry exports, empty main().
func TestInvokeJSONOnGoWasip1Tool(t *testing.T) {
	b, err := os.ReadFile("tool.wasm")
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	out, err := wasm.InvokeJSON(context.Background(), b, "echo", json.RawMessage(`{"x":1}`))
	t.Logf("InvokeJSON elapsed=%v out=%s err=%v", time.Since(start).Round(10*time.Millisecond), string(out), err)
	if err != nil {
		t.Logf("RESULT: wired agent-tool path FAILED for a textbook Go wasip1 tool module")
	} else {
		t.Logf("RESULT: wired agent-tool path works")
	}
}
