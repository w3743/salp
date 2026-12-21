# salp-echo-wasm

A minimal (<100 lines) Salp community WASM plugin example. The same `.wasm`
artifact runs unmodified on Windows and Linux `salp serve` instances.

The host exposes the controlled `salp` import module. Host functions include
`salp_self_identity`, `salp_stream_dial`, `salp_stream_read`,
`salp_stream_write`, `salp_stream_close`, `salp_mailbox_put/pull` and
`salp_kv_get/put/delete`.

Build (Go 1.24+; repository targets Go 1.26):

```
GOOS=wasip1 GOARCH=wasm go build -o echo.wasm .
salp plugin pack --artifact=echo.wasm --id=echo --protocol=/pub/<prefix>/echo/0.1.0/echo
salp plugin publish
```

Authoring rules for Go `wasip1` plugins:

- Export functions with `//go:wasmexport` (not `//export`, which produces zero
  exports under standard Go `wasip1` toolchains).
- Keep `main()` empty or non-blocking. Blocking `main()` stalls instantiation
  until the engine timeout kills it; `select{}` deadlocks with exit code 2.
  The host handles Go's clean `proc_exit(0)` at the end of `_start` and keeps
  the module open for subsequent exported calls.
- Reactor builds (`go build -buildmode=c-shared`, exporting `_initialize`) are
  also supported.
- Plugin KV is isolated per plugin and volatile (in-memory only).

The generated manifest binds the artifact hash and publisher AdmissionCert.
Community plugins may only register `/pub/<publisher_pubkey_prefix>/*`; the
host rejects any attempt to listen on `/salp/official/*`.
