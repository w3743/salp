# poc/omp_wasmfreeze — SALP-H1 (WASM engine timeout + freeze)

Run: `go test ./poc/omp_wasmfreeze/ -v` from repo root. All tests PASS.

- TestGuestLoopIgnoresContextDeadline
  - Shared engine (compiler backend, no WithCloseOnContextDone): DispatchHTTP
    still blocked after 2s despite a 300ms ctx deadline — the engine's 5s
    timeout never fires on pure guest loops.
  - A/B control: identical hand-built module under an interpreter runtime WITH
    WithCloseOnContextDone(true) is interrupted at exactly 300ms with
    ExitCodeDeadlineExceeded (0xefffffff). The hand-built module (handspin.go,
    no _start/proc_exit) keeps the module OPEN, so the interrupt is genuinely
    deadline-driven, not closed-module detection.
- TestInfiniteStartFreezesWholeEngine
  - An infinite start function holds e.mu across Instantiate: Close and every
    other engine operation freeze with it.

GC-STW stall (diagnosed 2026-12-21):
With a compiler-backend guest spin leaked, the next large allocation stalls the
ENTIRE process — stop-the-world cannot complete because the spinning M runs
wazevo machine code without safepoint polls. Repro A/B (diagnostic tests
removed after capture; see git history of this dir):
  GOGC=on  → binary hangs at CompileModule (even its own -timeout timer freezes)
  GOGC=off → identical sequence passes in 0.67s
The tests above call debug.SetGCPercent(-1) after leaking the spin so the test
binary itself can finish. After the WithCloseOnContextDone fix, spin calls die
at the engine timeout and GC completes normally.

Go-built variant modules (spinmod/startmod → spin.wasm/startloop.wasm) document
the real-toolchain behavior used by TestInfiniteStartFreezesWholeEngine.
