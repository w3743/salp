# Salp Plugin Runtime Specification (v1)

## Trust tiers
- `OFFICIAL`: manifest `official_sig_chain` contains signatures over the
  canonical manifest payload by at least 2/3 of the configured offline root
  keys. Official plugins may register `/salp/official/*` protocol IDs and are
  rendered with a host-controlled, non-forgeable official badge.
- `COMMUNITY`: publisher holds a valid `AdmissionCert`; `publisher_pubkey`
  equals the cert subject; `publisher_sig` verifies over the canonical manifest
  payload. Community plugins are restricted to
  `/pub/<publisher_pubkey_prefix>/<name>/<version>/*` and are labelled
  unofficial with publisher fingerprint and capability list.
- `REVOKED`: artifact hash, publisher key, cert or peer is on the revocation
  list. The host refuses to start the plugin, blocks its streams and stops
  index forwarding.

The canonical manifest payload is deterministic JSON of all fields except
`official_sig_chain` and `publisher_sig`.

## Capabilities
Declared as `{type, scope}`:
`net:dial`, `net:listen`, `mailbox:put`, `mailbox:pull`, `kv:rw`, `ui:mount`,
`quota:hook`. Protocol-scoped grants use scope prefixes; byte quotas use a
numeric scope. The user approves grants; the host's `CapabilityGuard`
intercepts every `CoreHost` call and checks protocol namespace, capability
scope and quota. KV keys are automatically prefixed with `<plugin_id>:` and
isolated per plugin.

## Runtimes
- `RUNTIME_BUILTIN`: statically compiled official plugins (single-file desktop
  build), in-memory pipe channel.
- `RUNTIME_WASM_SANDBOX`: wazero engine with bounded memory pages, execution
  timeout, zero filesystem mounts, and only the controlled host functions.
- `RUNTIME_NATIVE_IPC`: official-only; Unix socket mode 0600 or Windows
  Named Pipe with current-user ACL plus one-time random token handshake.

## WASM host functions
| Function | Semantics |
|---|---|
| `salp_self_identity(out_ptr, out_cap)` | peer ID + public key, never private key |
| `salp_verify_peer(peer_ptr, peer_len, out_ptr, out_cap)` | admission status |
| `salp_stream_dial(peer_ptr, peer_len, proto_ptr, proto_len, policy_ptr, policy_len)` | namespace+capability checked, returns handle |
| `salp_stream_read(handle, buf_ptr, buf_len)` / `salp_stream_write` / `salp_stream_close` | per-plugin stream I/O |
| `salp_mailbox_put(env_ptr, env_len)` | put only under declared protocol IDs |
| `salp_mailbox_pull(proto_ptr, proto_len, cursor_ptr, cursor_len, out_ptr, out_cap)` | pull only own protocol IDs |
| `salp_kv_get` / `salp_kv_put` / `salp_kv_delete` | auto `<plugin_id>:` prefix + quota |
| `salp_ui_respond(req_id, status, body_ptr, body_len)` | bounded UI reverse-proxy response |

Negative return codes indicate denial/error; host never exposes private keys,
host paths or raw sockets.
