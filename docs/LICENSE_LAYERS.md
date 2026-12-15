# Salp License Layering

Salp separates tightly-coupled network/plugin implementation from interfaces
that third-party plugin developers and protocol implementers should be able to
reuse without copyleft obligations.

| Path | License | Rationale |
| :--- | :--- | :--- |
| `proto/` | Apache-2.0 (see `proto/LICENSE`) | Protobuf contracts are a stable public interface. |
| `specs/` | Apache-2.0 (see `specs/LICENSE`) | Protocol specifications and test vectors are public standards material. |
| Plugin development SDK / templates (`examples/`, `salpctl plugin init` output) | Apache-2.0 | Community developers must be able to build and publish plugins freely. |
| `pkg/transport/easytier/` | LGPL-3.0 | Stays strictly at the EasyTier adapter boundary; no EasyTier types leak into other packages. |
| `plugins/im`, `voice`, `drive`, `ledger`, `webui`, `tunnel`, `socks5` and the integrated desktop distribution | AGPL-3.0 (see root `LICENSE`) | Official collaboration features and the integrated single-file distribution. |
| Remaining root host/backbone code | AGPL-3.0 | Host implementation that combines with the official plugins. |

Notes:
- `pkg/pluginhost/wasm` exposes only the controlled host function ABI; plugin
  authors link against the documented ABI in `specs/04_plugin_runtime.md`, not
  against host internals.
- Generated Go code under `pkg/pluginhost/pb/` is derived from the
  Apache-2.0 `proto/` contracts and may be distributed under Apache-2.0 as part
  of an SDK.
- Any third-party dependencies retain their own licenses; see
  `docs/THIRD_PARTY_NOTICES.md` for the current inventory.
