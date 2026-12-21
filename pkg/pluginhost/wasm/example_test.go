package wasm

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

type noopHost struct{}

func (noopHost) SelfIdentity(context.Context) (string, []byte, error) {
	return "peer", []byte("pub"), nil
}
func (noopHost) VerifyPeer(context.Context, string, []byte) (bool, error) { return true, nil }
func (noopHost) DialStream(context.Context, string, string, string) (uint64, error) {
	return 0, nil
}
func (noopHost) StreamRead(context.Context, uint64, []byte) (int, error)  { return 0, nil }
func (noopHost) StreamWrite(context.Context, uint64, []byte) (int, error) { return 0, nil }
func (noopHost) StreamClose(context.Context, uint64) error                { return nil }
func (noopHost) MailboxPut(context.Context, []byte) error                 { return nil }
func (noopHost) MailboxPull(context.Context, string, string, int) ([]byte, error) {
	return nil, nil
}
func (noopHost) KVGet(context.Context, string) ([]byte, bool, error)  { return nil, false, nil }
func (noopHost) KVPut(context.Context, string, []byte) error          { return nil }
func (noopHost) KVDelete(context.Context, string) error               { return nil }
func (noopHost) UIRespond(context.Context, uint32, int, []byte) error { return nil }

type recordingSiteHost struct {
	noopHost
	kv             map[string][]byte
	registeredSite string
	registeredMode int
	lastStatus     int
	lastBody       []byte
}

func (h *recordingSiteHost) KVGet(_ context.Context, key string) ([]byte, bool, error) {
	v, ok := h.kv[key]
	return append([]byte(nil), v...), ok, nil
}
func (h *recordingSiteHost) KVPut(_ context.Context, key string, val []byte) error {
	h.kv[key] = append([]byte(nil), val...)
	return nil
}
func (h *recordingSiteHost) CASPutBlock(context.Context, []byte) (string, error) { return "", nil }
func (h *recordingSiteHost) CASGetBlock(context.Context, string) ([]byte, error) { return nil, nil }
func (h *recordingSiteHost) KVScan(context.Context, string) ([]byte, error)      { return nil, nil }
func (h *recordingSiteHost) HTTPRegisterSite(_ context.Context, name string, mode int) error {
	h.registeredSite = name
	h.registeredMode = mode
	return nil
}
func (h *recordingSiteHost) HTTPRespond(_ context.Context, _ uint32, status int, _ []byte, body []byte) error {
	h.lastStatus = status
	h.lastBody = append([]byte(nil), body...)
	return nil
}

func buildExampleWASM(t *testing.T, name string) []byte {
	t.Helper()
	exampleDir, err := filepath.Abs(filepath.Join("..", "..", "..", "examples", name))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(exampleDir, "go.mod")); err != nil {
		t.Skipf("example module %s not found: %v", name, err)
	}
	out := filepath.Join(t.TempDir(), name+".wasm")
	cmd := exec.Command("go", "build", "-o", out, ".")
	cmd.Dir = exampleDir
	cmd.Env = append(os.Environ(), "GOOS=wasip1", "GOARCH=wasm")
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build example %s: %v: %s", name, err, output)
	}
	wasmBytes, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	return wasmBytes
}

func assertExportedFunctions(t *testing.T, eng *Engine, pluginID string, want ...string) {
	t.Helper()
	eng.mu.Lock()
	pi := eng.plugins[pluginID]
	eng.mu.Unlock()
	if pi == nil || pi.mod == nil {
		t.Fatalf("plugin %q not instantiated", pluginID)
	}
	for _, fn := range want {
		if pi.mod.ExportedFunction(fn) == nil {
			t.Fatalf("plugin %q missing expected WASM export %q", pluginID, fn)
		}
	}
}

func TestExampleWASMPluginInstantiates(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping cross-compile in short mode")
	}

	eng, err := NewEngine(Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close(context.Background())

	t.Run("salp-echo-wasm", func(t *testing.T) {
		wasmBytes := buildExampleWASM(t, "salp-echo-wasm")
		if err := eng.Validate(wasmBytes); err != nil {
			t.Fatalf("validate echo wasm: %v", err)
		}
		if err := eng.Instantiate(context.Background(), "echo", wasmBytes, noopHost{}); err != nil {
			t.Fatalf("instantiate echo wasm: %v", err)
		}
		assertExportedFunctions(t, eng, "echo", "salp_plugin_handle_stream")
	})

	t.Run("salp-site-wasm", func(t *testing.T) {
		wasmBytes := buildExampleWASM(t, "salp-site-wasm")
		if err := eng.Validate(wasmBytes); err != nil {
			t.Fatalf("validate site wasm: %v", err)
		}
		host := &recordingSiteHost{kv: map[string][]byte{}}
		if err := eng.Instantiate(context.Background(), "site", wasmBytes, host); err != nil {
			t.Fatalf("instantiate site wasm: %v", err)
		}
		assertExportedFunctions(t, eng, "site", "salp_alloc", "salp_free", "salp_on_http_request")
		if host.registeredSite != "myblog" || host.registeredMode != 1 {
			t.Fatalf("expected site registration myblog/1 from main(), got %q/%d", host.registeredSite, host.registeredMode)
		}
		if err := eng.DispatchHTTP(context.Background(), "site", 1, "GET", "/hello", nil); err != nil {
			t.Fatalf("first DispatchHTTP: %v", err)
		}
		if host.lastStatus != 200 || !strings.Contains(string(host.lastBody), "Isolated KV Views: 1") {
			t.Fatalf("unexpected first response: status=%d body=%s", host.lastStatus, host.lastBody)
		}
		if err := eng.DispatchHTTP(context.Background(), "site", 2, "GET", "/again", nil); err != nil {
			t.Fatalf("second DispatchHTTP: %v", err)
		}
		if host.lastStatus != 200 || !strings.Contains(string(host.lastBody), "Isolated KV Views: 2") {
			t.Fatalf("unexpected second response: status=%d body=%s", host.lastStatus, host.lastBody)
		}
	})

	t.Run("salp-tool-wasm", func(t *testing.T) {
		wasmBytes := buildExampleWASM(t, "salp-tool-wasm")
		if err := eng.Validate(wasmBytes); err != nil {
			t.Fatalf("validate tool wasm: %v", err)
		}
		if err := eng.Instantiate(context.Background(), "tool", wasmBytes, noopHost{}); err != nil {
			t.Fatalf("instantiate tool wasm: %v", err)
		}
		assertExportedFunctions(t, eng, "tool", "salp_alloc", "salp_free", "echo")
		out, err := InvokeJSON(context.Background(), wasmBytes, "echo", json.RawMessage(`{"ok":true}`))
		if err != nil {
			t.Fatalf("InvokeJSON tool wasm: %v", err)
		}
		if string(out) != `{"ok":true}` {
			t.Fatalf("unexpected tool output: %s", out)
		}
	})
}
