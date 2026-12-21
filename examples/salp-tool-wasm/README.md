# salp-tool-wasm

Minimal Go `wasip1` agent-tool plugin example using the canonical Salp WASM
contract:

- Exports `salp_alloc(i32) -> i32`, optional `salp_free(i32, i32)`, and a tool
  entry `echo(i32, i32) -> i64` (pointer in high 32 bits, length in low 32 bits)
  using `//go:wasmexport`.
- Keeps `main()` empty (non-blocking). The host initializes `_start` and handles
  Go `wasip1`'s clean `proc_exit(0)` so the module remains open and executable.
- Retains allocated input/output slices so Go GC cannot reclaim them before the
  host finishes reading or writing linear memory.

Build (Go 1.24+):

```bash
GOOS=wasip1 GOARCH=wasm go build -o tool.wasm .
```

Reactor mode is also supported:

```bash
GOOS=wasip1 GOARCH=wasm go build -buildmode=c-shared -o tool.wasm .
```
