# salp-echo-wasm

A minimal (<100 lines) Salp community WASM plugin example. The same `.wasm`
artifact runs unmodified on Windows and Linux `salpd` instances.

The host exposes the controlled `salp` import module. Host functions include
`salp_self_identity`, `salp_stream_dial`, `salp_stream_read`,
`salp_stream_write`, `salp_stream_close`, `salp_mailbox_put/pull` and
`salp_kv_get/put/delete`.

Build (once a WASM target is available):

```
GOOS=wasip1 GOARCH=wasm go build -o echo.wasm .
salpctl plugin pack --artifact=echo.wasm --id=echo --protocol=/pub/<prefix>/echo/0.1.0/echo
salpctl plugin publish
```

The generated manifest binds the artifact hash and publisher AdmissionCert.
Community plugins may only register `/pub/<publisher_pubkey_prefix>/*`; the
host rejects any attempt to listen on `/salp/official/*`.
