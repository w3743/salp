package wasm

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/metacubex/wazero/sys"
)

func buildGoWasip1(t *testing.T, dir string, extraArgs ...string) []byte {
	t.Helper()
	out := filepath.Join(t.TempDir(), "mod.wasm")
	args := append([]string{"build"}, extraArgs...)
	args = append(args, "-o", out, ".")
	cmd := exec.Command("go", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GOOS=wasip1", "GOARCH=wasm")
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go %v in %s failed: %v\n%s", args, dir, err, output)
	}
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func writeTempWasip1Module(t *testing.T, src string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module tmpwasm\n\ngo 1.24\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

// handSpinWasm builds a minimal wasm module with no start section, no _start,
// and no WASI imports so interruptions are strictly deadline/cancel-driven.
func handSpinWasm(exportName string, paramCount byte, resultType byte) []byte {
	b := []byte{0, 97, 115, 109, 1, 0, 0, 0}
	section := func(id byte, data []byte) {
		b = append(b, id, byte(len(data)))
		b = append(b, data...)
	}
	ft := []byte{1, 0x60, paramCount}
	for i := byte(0); i < paramCount; i++ {
		ft = append(ft, 0x7f)
	}
	ft = append(ft, 1, resultType)
	section(1, ft)
	section(3, []byte{1, 0})
	section(5, []byte{1, 0, 1})
	name := []byte(exportName)
	exp := []byte{2, byte(len(name))}
	exp = append(exp, name...)
	exp = append(exp, 0, 0)
	exp = append(exp, 6, 'm', 'e', 'm', 'o', 'r', 'y', 2, 0)
	section(7, exp)
	body := []byte{
		0x00,       // no locals
		0x02, 0x40, // block (void)
		0x03, 0x40, // loop (void)
		0x0c, 0x00, // br 0
		0x0b,       // end loop
		0x0b,       // end block
		0x41, 0x00, // i32.const 0
		0x0b, // end
	}
	section(10, append([]byte{1, byte(len(body))}, body...))
	return b
}

// handNoopHTTPWasm exports a salp_on_http_request that immediately returns 0.
func handNoopHTTPWasm() []byte {
	b := []byte{0, 97, 115, 109, 1, 0, 0, 0}
	section := func(id byte, data []byte) {
		b = append(b, id, byte(len(data)))
		b = append(b, data...)
	}
	section(1, []byte{1, 0x60, 7, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 1, 0x7f})
	section(3, []byte{1, 0})
	section(5, []byte{1, 0, 1})
	name := []byte("salp_on_http_request")
	exp := []byte{2, byte(len(name))}
	exp = append(exp, name...)
	exp = append(exp, 0, 0)
	exp = append(exp, 6, 'm', 'e', 'm', 'o', 'r', 'y', 2, 0)
	section(7, exp)
	body := []byte{0x00, 0x41, 0x00, 0x0b}
	section(10, append([]byte{1, byte(len(body))}, body...))
	return b
}

func TestTolerateGoWasip1Close(t *testing.T) {
	if err := tolerateGoWasip1Close(nil); err != nil {
		t.Fatalf("nil: got %v", err)
	}
	if err := tolerateGoWasip1Close(wasiExitZeroSentinel{}); err != nil {
		t.Fatalf("sentinel: got %v", err)
	}
	if err := tolerateGoWasip1Close(sys.NewExitError(0)); err != nil {
		t.Fatalf("exit 0: got %v", err)
	}
	for _, code := range []uint32{1, 2, sys.ExitCodeDeadlineExceeded, sys.ExitCodeContextCanceled} {
		if err := tolerateGoWasip1Close(sys.NewExitError(code)); err == nil {
			t.Fatalf("exit %#x should remain an error", code)
		}
	}
	boom := errors.New("boom")
	if !errors.Is(tolerateGoWasip1Close(boom), boom) {
		t.Fatalf("arbitrary error should pass through")
	}
}

func TestDispatchHTTPInterruptsPureGuestLoop(t *testing.T) {
	eng, err := NewEngine(Config{Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close(context.Background())

	spin := handSpinWasm("salp_on_http_request", 7, 0x7f)
	if err := eng.Instantiate(context.Background(), "spin", spin, noopHost{}); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	start := time.Now()
	err = eng.DispatchHTTP(ctx, "spin", 1, "GET", "/x", nil)
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("expected deadline error from pure-guest infinite loop")
	}
	var ee *sys.ExitError
	if !errors.As(err, &ee) || ee.ExitCode() != sys.ExitCodeDeadlineExceeded {
		t.Fatalf("expected ExitCodeDeadlineExceeded, got %v", err)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("timeout not prompt: elapsed %v", elapsed)
	}

	// Verify GC STW completes normally (no leaked spinning wazevo thread).
	buf := make([]byte, 5<<20)
	buf[0] = 1
	runtime.GC()
	if buf[0] != 1 {
		t.Fatal("unexpected memory corruption")
	}
}

func TestEngineCloseInterruptsRunningGuestPromptly(t *testing.T) {
	eng, err := NewEngine(Config{Timeout: 10 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	spin := handSpinWasm("salp_on_http_request", 7, 0x7f)
	if err := eng.Instantiate(context.Background(), "spin", spin, noopHost{}); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		done <- eng.DispatchHTTP(context.Background(), "spin", 1, "GET", "/", nil)
	}()
	time.Sleep(150 * time.Millisecond)

	start := time.Now()
	if err := eng.Close(context.Background()); err != nil {
		t.Fatalf("Close: %v", err)
	}
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("expected spinning DispatchHTTP to fail on Close")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("DispatchHTTP did not stop promptly after Engine.Close")
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("Close blocked too long: %v", time.Since(start))
	}
}

func TestDispatchHTTPInterruptsAllocLoop(t *testing.T) {
	eng, err := NewEngine(Config{Timeout: 300 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close(context.Background())

	// Module with spinning salp_alloc and noop salp_on_http_request.
	b := []byte{0, 97, 115, 109, 1, 0, 0, 0}
	section := func(id byte, data []byte) {
		b = append(b, id, byte(len(data)))
		b = append(b, data...)
	}
	section(1, []byte{
		2,
		0x60, 1, 0x7f, 1, 0x7f,
		0x60, 7, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 1, 0x7f,
	})
	section(3, []byte{2, 0, 1})
	section(5, []byte{1, 0, 1})
	exp := []byte{3}
	exp = append(exp, byte(len("salp_alloc")))
	exp = append(exp, "salp_alloc"...)
	exp = append(exp, 0, 0)
	exp = append(exp, byte(len("salp_on_http_request")))
	exp = append(exp, "salp_on_http_request"...)
	exp = append(exp, 0, 1)
	exp = append(exp, 6, 'm', 'e', 'm', 'o', 'r', 'y', 2, 0)
	section(7, exp)
	spinBody := []byte{0x00, 0x02, 0x40, 0x03, 0x40, 0x0c, 0x00, 0x0b, 0x0b, 0x41, 0x00, 0x0b}
	noopBody := []byte{0x00, 0x41, 0x00, 0x0b}
	code := []byte{2, byte(len(spinBody))}
	code = append(code, spinBody...)
	code = append(code, byte(len(noopBody)))
	code = append(code, noopBody...)
	section(10, code)

	if err := eng.Instantiate(context.Background(), "spinalloc", b, noopHost{}); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	err = eng.DispatchHTTP(context.Background(), "spinalloc", 1, "GET", "/x", nil)
	if err == nil {
		t.Fatal("expected salp_alloc infinite loop to time out")
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("salp_alloc timeout took too long: %v", time.Since(start))
	}
}

func TestInfiniteStartLoopTimesOutAndIsolatesOtherPlugins(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping cross-compile in short mode")
	}
	startDir := writeTempWasip1Module(t, `//go:build wasip1
package main
var sink uint32
func main() {
	for {
		sink++
	}
}
`)
	startWASM := buildGoWasip1(t, startDir)
	okWASM := handNoopHTTPWasm()

	eng, err := NewEngine(Config{Timeout: 800 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close(context.Background())

	startDone := make(chan error, 1)
	go func() {
		startDone <- eng.Instantiate(context.Background(), "starter", startWASM, noopHost{})
	}()

	// Give the spinning _start time to begin executing.
	time.Sleep(150 * time.Millisecond)

	// Per-plugin isolation: another plugin must validate, instantiate, and serve
	// while "starter" is stuck in its _start loop.
	otherStart := time.Now()
	if err := eng.Validate(okWASM); err != nil {
		t.Fatalf("Validate blocked/failed during peer start loop: %v", err)
	}
	if err := eng.Instantiate(context.Background(), "healthy", okWASM, noopHost{}); err != nil {
		t.Fatalf("Instantiate blocked/failed during peer start loop: %v", err)
	}
	if err := eng.DispatchHTTP(context.Background(), "healthy", 1, "GET", "/", nil); err != nil {
		t.Fatalf("DispatchHTTP blocked/failed during peer start loop: %v", err)
	}
	if time.Since(otherStart) > 600*time.Millisecond {
		t.Fatalf("healthy plugin was stalled by spinning starter (%v)", time.Since(otherStart))
	}

	// The spinning _start itself must terminate via timeout.
	select {
	case err := <-startDone:
		if err == nil {
			t.Fatal("expected timeout error from infinite _start")
		}
		var ee *sys.ExitError
		if !errors.As(err, &ee) || ee.ExitCode() != sys.ExitCodeDeadlineExceeded {
			t.Fatalf("expected ExitCodeDeadlineExceeded from _start, got %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("infinite _start was not interrupted by engine timeout")
	}

	// ClosePlugin must also interrupt an in-flight _start well before a long timeout.
	longEng, err := NewEngine(Config{Timeout: 10 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer longEng.Close(context.Background())

	startDone2 := make(chan error, 1)
	go func() {
		startDone2 <- longEng.Instantiate(context.Background(), "starter2", startWASM, noopHost{})
	}()
	time.Sleep(200 * time.Millisecond)
	closeStart := time.Now()
	if err := longEng.ClosePlugin("starter2"); err != nil {
		t.Fatalf("ClosePlugin: %v", err)
	}
	select {
	case err := <-startDone2:
		if err == nil {
			t.Fatal("expected canceled error from _start on ClosePlugin")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("ClosePlugin did not interrupt spinning _start promptly")
	}
	if time.Since(closeStart) > 2*time.Second {
		t.Fatalf("ClosePlugin took too long: %v", time.Since(closeStart))
	}
}

func TestGoWasip1InvokeJSONAndNonZeroExit(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping cross-compile in short mode")
	}
	toolDir, err := filepath.Abs(filepath.Join("..", "..", "..", "examples", "salp-tool-wasm"))
	if err != nil {
		t.Fatal(err)
	}
	defaultWASM := buildGoWasip1(t, toolDir)
	reactorWASM := buildGoWasip1(t, toolDir, "-buildmode=c-shared")

	for _, tc := range []struct {
		name     string
		artifact []byte
	}{
		{"default_start_proc_exit_0", defaultWASM},
		{"reactor_cshared_initialize", reactorWASM},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := json.RawMessage(`{"x":1,"msg":"hello"}`)
			out, err := InvokeJSON(context.Background(), tc.artifact, "echo", in)
			if err != nil {
				t.Fatalf("InvokeJSON failed: %v", err)
			}
			if string(out) != string(in) {
				t.Fatalf("InvokeJSON got %s want %s", out, in)
			}
		})
	}

	// Non-zero exit (deadlock exit code 2) must still fail cleanly.
	deadlockDir := writeTempWasip1Module(t, `//go:build wasip1
package main
func main() { select {} }
`)
	deadlockWASM := buildGoWasip1(t, deadlockDir)
	if _, err := InvokeJSON(context.Background(), deadlockWASM, "echo", json.RawMessage(`{}`)); err == nil {
		t.Fatal("expected error for module exiting with deadlock code 2")
	}
}

func TestGoWasip1DispatchHTTPSucceedsRepeatedly(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping cross-compile in short mode")
	}
	dir := writeTempWasip1Module(t, `//go:build wasip1
package main

import (
	"runtime"
	"strconv"
	"unsafe"
)

//go:wasmimport salp salp_http_respond
func salpHTTPRespond(reqID uint32, status int32, hdrPtr, hdrLen, bodyPtr, bodyLen uint32) int32

var (
	liveAllocs = map[uint32][]byte{}
	counter    int
)

//go:wasmexport salp_alloc
func salpAlloc(size uint32) uint32 {
	if size == 0 {
		return 0
	}
	b := make([]byte, size)
	ptr := uint32(uintptr(unsafe.Pointer(&b[0])))
	liveAllocs[ptr] = b
	return ptr
}

//go:wasmexport salp_free
func salpFree(ptr, _ uint32) {
	delete(liveAllocs, ptr)
}

//go:wasmexport salp_on_http_request
func salpOnHTTPRequest(reqID, _, _, _, _, _, _ uint32) int32 {
	counter++
	runtime.GC()
	body := []byte(strconv.Itoa(counter))
	return salpHTTPRespond(reqID, 200, 0, 0, uint32(uintptr(unsafe.Pointer(&body[0]))), uint32(len(body)))
}

func main() {}
`)
	modWASM := buildGoWasip1(t, dir)
	eng, err := NewEngine(Config{Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close(context.Background())

	host := &recordingSiteHost{kv: map[string][]byte{}}
	if err := eng.Instantiate(context.Background(), "ret", modWASM, host); err != nil {
		t.Fatalf("Instantiate: %v", err)
	}
	for i := 1; i <= 3; i++ {
		if err := eng.DispatchHTTP(context.Background(), "ret", uint32(i), "GET", "/test", nil); err != nil {
			t.Fatalf("DispatchHTTP #%d failed (phantom proc_exit close?): %v", i, err)
		}
		got := string(host.lastBody)
		want := string(rune('0' + i))
		if got != want {
			t.Fatalf("DispatchHTTP #%d body = %q want %q", i, got, want)
		}
	}
}
