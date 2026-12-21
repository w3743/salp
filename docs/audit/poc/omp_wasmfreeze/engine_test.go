//go:build auditpoc

package ompwasmfreeze

import (
	"context"
	"errors"
	"os"
	"runtime/debug"
	"testing"
	"time"

	"github.com/metacubex/wazero"
	"github.com/metacubex/wazero/imports/wasi_snapshot_preview1"
	"github.com/metacubex/wazero/sys"
	"github.com/w3743/salp/pkg/pluginhost/wasm"
)

func readFile(t *testing.T, p string) []byte {
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestGuestLoopIgnoresContextDeadline proves the shared plugin engine does NOT
// interrupt guest execution when the context deadline passes: the metacubex
// wazero fork only inserts periodic ctx checks when the runtime is built with
// WithCloseOnContextDone(true), which wasm.NewEngine omits.
//
// The module is hand-built (handSpinWasm: no _start, no proc_exit) so that an
// observed interrupt is deadline-driven rather than closed-module detection.
func TestGuestLoopIgnoresContextDeadline(t *testing.T) {
	spin := handSpinWasm()
	eng, err := wasm.NewEngine(wasm.Config{}) // Timeout defaults to 5s
	if err != nil {
		t.Fatal(err)
	}
	// NB: no deferred eng.Close — closing the engine while the spin call runs
	// is demonstrated explicitly below (and then deliberately leaked).
	if err := eng.Instantiate(context.Background(), "spin", spin, stubHost{}); err != nil {
		t.Fatal(err)
	}

	done := make(chan error, 1)
	shortCtx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	go func() {
		done <- eng.DispatchHTTP(shortCtx, "spin", 1, "GET", "/x", nil)
	}()

	select {
	case <-done:
		t.Errorf("DispatchHTTP returned before the guest loop finished — deadline enforced (unexpected)")
	case <-time.After(2 * time.Second):
		t.Logf("CONFIRMED: DispatchHTTP still blocked after 2s despite a 300ms ctx deadline (engine timeout %v never fires on pure guest loops)", eng.Config().Timeout)
	}

	// Closing the engine while a plugin spins also blocks (module close waits
	// on the running call), so a single malicious plugin can wedge shutdown.
	closeDone := make(chan struct{})
	go func() {
		_ = eng.Close(context.Background())
		close(closeDone)
	}()
	select {
	case <-closeDone:
		t.Logf("engine Close completed while spin still running")
	case <-time.After(1500 * time.Millisecond):
		t.Logf("CONFIRMED: engine Close also blocked >1.5s by the spinning plugin (shutdown wedge)")
	}

	// The leaked spin blocks GC stop-the-world (wazevo machine code has no
	// safepoint polls) — disable GC so the rest of this test binary can run.
	// This is itself the SALP-H1 GC-STW finding: with GC on, the next large
	// allocation freezes the whole process (repro: GOGC=on hangs at
	// CompileModule; GOGC=off passes — see poc/omp_wasmfreeze/README.md).
	debug.SetGCPercent(-1)

	// A/B: the same module under an interpreter runtime WITH
	// WithCloseOnContextDone (the shape InvokeJSON uses) IS interrupted —
	// and because the hand-built module has no _start/proc_exit, the module
	// is still OPEN, so the interrupt is genuinely deadline-driven.
	ctx := context.Background()
	rt := wazero.NewRuntimeWithConfig(ctx, wazero.NewRuntimeConfigInterpreter().
		WithMemoryLimitPages(256).WithCloseOnContextDone(true))
	defer rt.Close(context.Background())
	if _, err := wasi_snapshot_preview1.Instantiate(ctx, rt); err != nil {
		t.Fatal(err)
	}
	compiled, err := rt.CompileModule(ctx, spin)
	if err != nil {
		t.Fatal(err)
	}
	mod, err := rt.InstantiateModule(ctx, compiled, wazero.NewModuleConfig())
	if err != nil {
		t.Fatal(err)
	}
	fn := mod.ExportedFunction("salp_on_http_request")
	if fn == nil {
		t.Fatal("export not found")
	}
	callCtx, callCancel := context.WithTimeout(ctx, 300*time.Millisecond)
	defer callCancel()
	start := time.Now()
	res, callErr := fn.Call(callCtx, 1, 1024, 0, 2048, 0, 3072, 0)
	elapsed := time.Since(start)
	var ee *sys.ExitError
	if callErr == nil {
		t.Errorf("expected deadline interruption, got result %v", res)
	} else if !errors.As(callErr, &ee) {
		t.Errorf("expected sys.ExitError, got %T: %v", callErr, callErr)
	} else if ee.ExitCode() != sys.ExitCodeDeadlineExceeded {
		t.Errorf("expected ExitCodeDeadlineExceeded, got exit code %#x (%v)", ee.ExitCode(), callErr)
	} else if elapsed > 1500*time.Millisecond {
		t.Errorf("deadline interrupt not prompt (elapsed %v)", elapsed)
	} else {
		t.Logf("A/B confirmed: deadline-driven interrupt after %v (exit code %#x = ExitCodeDeadlineExceeded)", elapsed.Round(10*time.Millisecond), ee.ExitCode())
	}
}

// TestInfiniteStartFreezesWholeEngine proves an infinite start function holds
// the engine mutex for the whole Instantiate call, blocking every other
// engine operation (Close, other Instantiate, DispatchHTTP of other plugins).
func TestInfiniteStartFreezesWholeEngine(t *testing.T) {
	// Same GC-STW rationale as above: the start loop leaks a spinning M.
	debug.SetGCPercent(-1)
	start := readFile(t, "startloop.wasm")
	eng, err := wasm.NewEngine(wasm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	// NB: no deferred Close — the engine lock stays latched by design; the
	// stuck start loop runs until the test binary exits.

	instantiateDone := make(chan error, 1)
	go func() {
		instantiateDone <- eng.Instantiate(context.Background(), "starter", start, stubHost{})
	}()

	// Give the start loop time to latch the engine lock.
	time.Sleep(500 * time.Millisecond)
	select {
	case <-instantiateDone:
		t.Fatalf("start-function instantiation returned unexpectedly")
	default:
	}

	closeDone := make(chan struct{})
	go func() {
		_ = eng.Close(context.Background())
		close(closeDone)
	}()
	select {
	case <-closeDone:
		t.Errorf("Close returned while a start-function loop runs — engine not frozen")
	case <-time.After(1500 * time.Millisecond):
		t.Logf("CONFIRMED: engine mutex held by the stuck Instantiate — Close blocked >1.5s; every other plugin operation is frozen with it")
	}
}

type stubHost struct{}

func (stubHost) SelfIdentity(ctx context.Context) (string, []byte, error) { return "p", nil, nil }
func (stubHost) VerifyPeer(ctx context.Context, id string, cert []byte) (bool, error) {
	return true, nil
}
func (stubHost) DialStream(ctx context.Context, peer, proto, policy string) (uint64, error) {
	return 0, nil
}
func (stubHost) StreamRead(ctx context.Context, h uint64, p []byte) (int, error) { return 0, nil }
func (stubHost) StreamWrite(ctx context.Context, h uint64, p []byte) (int, error) {
	return len(p), nil
}
func (stubHost) StreamClose(ctx context.Context, h uint64) error  { return nil }
func (stubHost) MailboxPut(ctx context.Context, env []byte) error { return nil }
func (stubHost) MailboxPull(ctx context.Context, proto, cursor string, limit int) ([]byte, error) {
	return nil, nil
}
func (stubHost) KVGet(ctx context.Context, key string) ([]byte, bool, error) { return nil, false, nil }
func (stubHost) KVPut(ctx context.Context, key string, val []byte) error     { return nil }
func (stubHost) KVDelete(ctx context.Context, key string) error              { return nil }
func (stubHost) UIRespond(ctx context.Context, req uint32, status int, body []byte) error {
	return nil
}
