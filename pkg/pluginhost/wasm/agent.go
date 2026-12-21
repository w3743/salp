package wasm

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/metacubex/wazero"
)

// InvokeJSON runs one declared tool in a fresh sandbox without Salp host
// capabilities, filesystem, environment, or network access. The module exports
// salp_alloc(i32)->i32 and entry(i32,i32)->i64 (pointer high, length low).
// Both standard Go wasip1 modules (_start + proc_exit(0)) and reactor modules
// (_initialize) are supported alongside minimal modules with no start export.
func InvokeJSON(ctx context.Context, artifact []byte, entry string, input json.RawMessage) (json.RawMessage, error) {
	const max = 64 << 10
	if len(artifact) > 16<<20 || len(input) > max || !json.Valid(input) {
		return nil, errors.New("invalid tool input or module size")
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	rt := wazero.NewRuntimeWithConfig(ctx, wazero.NewRuntimeConfigInterpreter().WithMemoryLimitPages(256).WithCloseOnContextDone(true))
	defer rt.Close(context.Background())
	if err := instantiateWASI(ctx, rt); err != nil {
		return nil, err
	}
	compiled, err := rt.CompileModule(ctx, artifact)
	if err != nil {
		return nil, err
	}
	mod, err := instantiateModuleWithWASIStart(ctx, rt, compiled, "")
	if err != nil {
		return nil, err
	}
	alloc, run, mem := mod.ExportedFunction("salp_alloc"), mod.ExportedFunction(entry), mod.Memory()
	if alloc == nil || run == nil || mem == nil {
		return nil, errors.New("missing JSON tool exports")
	}
	p, err := alloc.Call(ctx, uint64(len(input)))
	err = tolerateGoWasip1Close(err)
	if err != nil || len(p) != 1 || p[0] > 0xffffffff || !mem.Write(uint32(p[0]), input) {
		return nil, errors.New("invalid tool buffer")
	}
	out, err := run.Call(ctx, p[0], uint64(len(input)))
	err = tolerateGoWasip1Close(err)
	if err != nil || len(out) != 1 {
		return nil, errors.New("tool execution failed")
	}
	n := uint32(out[0])
	if n == 0 || n > max {
		return nil, errors.New("invalid tool output size")
	}
	b, ok := mem.Read(uint32(out[0]>>32), n)
	if !ok || !json.Valid(b) {
		return nil, errors.New("invalid JSON tool result")
	}
	return append(json.RawMessage(nil), b...), nil
}
