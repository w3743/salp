package wasm

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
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

func TestExampleWASMPluginInstantiates(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping cross-compile in short mode")
	}
	exampleDir, err := filepath.Abs(filepath.Join("..", "..", "..", "examples", "salp-echo-wasm"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(exampleDir, "go.mod")); err != nil {
		t.Skipf("example module not found: %v", err)
	}
	out := filepath.Join(t.TempDir(), "echo.wasm")
	cmd := exec.Command("go", "build", "-o", out, ".")
	cmd.Dir = exampleDir
	cmd.Env = append(os.Environ(), "GOOS=wasip1", "GOARCH=wasm")
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build example wasm: %v: %s", err, output)
	}
	wasmBytes, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	eng, err := NewEngine(Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close(context.Background())
	if err := eng.Validate(wasmBytes); err != nil {
		t.Fatalf("validate example wasm: %v", err)
	}
	if err := eng.Instantiate(context.Background(), "echo", wasmBytes, noopHost{}); err != nil {
		t.Fatalf("instantiate example wasm: %v", err)
	}
}
