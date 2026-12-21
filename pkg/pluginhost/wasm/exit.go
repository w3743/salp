package wasm

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/metacubex/wazero"
	"github.com/metacubex/wazero/api"
	"github.com/metacubex/wazero/imports/wasi_snapshot_preview1"
	"github.com/metacubex/wazero/sys"
)

// wasiExitZeroSentinel is panicked by the host's proc_exit override when a
// guest exits cleanly with code 0. Unlike sys.NewExitError(0), wazero does not
// mark the module closed when recovering a non-ExitError panic from a direct
// api.Function.Call, so standard Go wasip1 modules (empty main() calling
// proc_exit(0) at the end of _start) remain open and usable for exported calls.
type wasiExitZeroSentinel struct{}

func (wasiExitZeroSentinel) Error() string { return "wasm: wasi proc_exit(0)" }

func isExitZeroSentinel(err error) bool {
	if err == nil {
		return false
	}
	var s wasiExitZeroSentinel
	return errors.As(err, &s)
}

// tolerateGoWasip1Close treats Go wasip1's steady-state clean exit
// (proc_exit(0) / ExitCode 0) as success; non-zero exit codes (including
// ExitCodeDeadlineExceeded and ExitCodeContextCanceled) remain errors.
func tolerateGoWasip1Close(err error) error {
	if isExitZeroSentinel(err) {
		return nil
	}
	var ee *sys.ExitError
	if errors.As(err, &ee) && ee.ExitCode() == 0 {
		return nil
	}
	return err
}

// withDefaultTimeout bounds ctx to timeout when ctx has no deadline or a later
// deadline than time.Now().Add(timeout).
func withDefaultTimeout(ctx context.Context, timeout time.Duration) (context.Context, context.CancelFunc) {
	if ctx == nil {
		ctx = context.Background()
	}
	if timeout <= 0 {
		return context.WithCancel(ctx)
	}
	if dl, ok := ctx.Deadline(); ok && time.Until(dl) <= timeout {
		return context.WithCancel(ctx)
	}
	return context.WithTimeout(ctx, timeout)
}

// instantiateWASI instantiates wasi_snapshot_preview1 with no preopens, args,
// or environment variables, and overrides proc_exit so exit code 0 unwinds
// without closing the module while non-zero exits and context cancellation
// close the module normally.
func instantiateWASI(ctx context.Context, rt wazero.Runtime) error {
	builder := rt.NewHostModuleBuilder(wasi_snapshot_preview1.ModuleName)
	wasi_snapshot_preview1.NewFunctionExporter().ExportFunctions(builder)
	builder.NewFunctionBuilder().
		WithGoModuleFunction(api.GoModuleFunc(func(callCtx context.Context, mod api.Module, stack []uint64) {
			code := uint32(stack[0])
			if code != 0 {
				_ = mod.CloseWithExitCode(callCtx, code)
				panic(sys.NewExitError(code))
			}
			// Do not mask an already-closed module or a canceled/timed-out context.
			if mod.IsClosed() {
				panic(sys.NewExitError(0))
			}
			if callCtx.Err() != nil {
				if errors.Is(callCtx.Err(), context.DeadlineExceeded) {
					_ = mod.CloseWithExitCode(callCtx, sys.ExitCodeDeadlineExceeded)
					panic(sys.NewExitError(sys.ExitCodeDeadlineExceeded))
				}
				_ = mod.CloseWithExitCode(callCtx, sys.ExitCodeContextCanceled)
				panic(sys.NewExitError(sys.ExitCodeContextCanceled))
			}
			panic(wasiExitZeroSentinel{})
		}), []api.ValueType{api.ValueTypeI32}, nil).
		Export("proc_exit")
	if _, err := builder.Instantiate(ctx); err != nil {
		return fmt.Errorf("wasm: init wasi: %w", err)
	}
	return nil
}

// instantiateModuleWithWASIStart instantiates compiled without letting wazero
// close the module when _start exits cleanly via proc_exit(0). It then runs
// _initialize (WASI reactor / Go -buildmode=c-shared) if exported, or _start
// (standard Go wasip1 command module) if exported. Modules without either
// export (e.g. hand-assembled modules) are left ready as-is.
func instantiateModuleWithWASIStart(ctx context.Context, rt wazero.Runtime, compiled wazero.CompiledModule, name string) (api.Module, error) {
	// Clear wazero's automatic start list because Runtime.InstantiateModule
	// unconditionally calls mod.Close on any error from a start function, even
	// sys.ExitError(0). We invoke _initialize/_start explicitly below.
	modCfg := wazero.NewModuleConfig().WithStartFunctions()
	if name != "" {
		modCfg = modCfg.WithName(name)
	}
	// Deliberately no WithDir/WithFS/WithArgs/WithEnv: zero host mounts or state.
	mod, err := rt.InstantiateModule(ctx, compiled, modCfg)
	if err != nil {
		return nil, err
	}
	var startFn api.Function
	if fn := mod.ExportedFunction("_initialize"); fn != nil {
		startFn = fn
	} else if fn := mod.ExportedFunction("_start"); fn != nil {
		startFn = fn
	}
	if startFn != nil {
		if _, err := startFn.Call(ctx); err != nil {
			if tolerateGoWasip1Close(err) != nil {
				_ = mod.Close(context.Background())
				return nil, err
			}
		}
	}
	return mod, nil
}
