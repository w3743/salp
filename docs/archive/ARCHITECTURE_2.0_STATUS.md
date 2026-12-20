# Salp 2.0 Architecture Implementation Status

> 历史快照。文件路径、功能与测试记录仅适用于当时的实现。当前版本请查阅[项目状态](../STATUS.md)。

> Historical implementation snapshot. For the current terminal-only desktop entry point, see the [README](../../README.md).

This document tracks the implementation state of the plan in
`salp_infrastructure_execution_plan.md`. It is updated as work progresses.

## Verified in this workspace

- Full regression suite: `go test -count=1 -timeout 600s ./...` passes
  (including the existing root package tests).
- Cross-builds verified for `linux/amd64`, `linux/arm64`, `windows/amd64`,
  `windows/arm64` via `scripts/build-cross.ps1`.
- `go build -tags builtin_official_plugins ./cmd/salp-desktop` passes.

## Implemented foundation

| Plan area | Location | State |
| :--- | :--- | :--- |
| Cross-platform sealing | `pkg/sealer` | Windows DPAPI/CNG-TPM, Linux systemd-creds/Argon2id, macOS Keychain; tested |
| Overlay transport / mux / mTLS / PING2 | `pkg/transport` | `OverlayBackend`, `StreamMux`, EasyTier adapter, signed latency probe; tested |
| Routing engine / quota | `pkg/routing` | hard filters, merged direct+relay candidates, `QuotaHook`, token bucket; tested |
| Identity / AdmissionCert / invites / join relay | `pkg/identity` | Ed25519 + ML-KEM-768 + X25519, `INV3`/`INV4`, relay stream; tested |
| Blind mailbox | `pkg/mailbox` | opaque envelopes, paging, expiry, persistence, deterministic replication; tested |
| Protobuf contracts | `proto/salp/v1`, `pkg/pluginhost/pb` | generated Go code |
| Plugin host | `pkg/pluginhost` | trust tiers, namespace enforcement, capability guard, CoreHost, builtin/IPC/WASM runtimes, persisted records; tested |
| WASM sandbox | `pkg/pluginhost/wasm` | wazero + WASI with zero host filesystem mounts, controlled host functions; example Go WASI plugin instantiates |
| Official/community indexes | `pkg/updater` | signature verification, anti-abuse, persistence, gossip streams, revocations, chunk store, A/B slot store; tested |
| Index/revocation gossip + A/B updates | `cmd/salpd`, `cmd/salp-desktop`, `cmd/salpctl` | signed official index sync, community index sync, publisher revocation gossip, stage/activate/rollback APIs and CLI; tested |
| Daemon / CLI / desktop | `cmd/salpd`, `salpctl`, `salp-desktop` | APIs for plugins, community index, chunks, revocations, official index, A/B updates; market console with CSRF/CSP |
| Official demo plugins | `plugins/tunnel`, `socks5` | real TCP tunnel and SOCKS5 CONNECT with admission checks; tested |
| Ledger quota plugin | `plugins/ledger` | contribution transfer + `routing.QuotaHook`; tested |
| Official collaboration plugins | `plugins/im`, `plugins/voice`, `plugins/drive`, `plugins/ledger`, `plugins/webui` | full `BuiltinPlugin` stream services, Noise_XX/IK (`plugins/im/noise.go`), MLS epoch schedule (`plugins/im/mls.go`), Double Ratchet + group state, CBR/AES-GCM voice rooms, chunked multi-relay drive, signed ledger transfers + `QuotaHook`, host-controlled `/p/<plugin_id>/*` shell proxy; tested |
| Desktop & daemon host wiring | `cmd/salp-desktop`, `cmd/salpd`, `build.ps1` | `salp-desktop` wires `BuiltinPlugin` services (no placeholder echo), `mailbox.Store`, `routing.Router`, `cas.Store`, `gateway`, `/p/*` shell, embedded trust root, and `build.ps1 -ClientEntry desktop` (`-tags builtin_official_plugins`); tested |
| Specs / vectors / licenses | `specs/`, `proto/LICENSE`, `specs/LICENSE`, `docs/LICENSE_LAYERS.md` | 6 specs (including IPv6/WASM sites/fallback) + JSON vectors (`noise_mls_vectors.json` included) + license layering |

## Remaining external / legacy items

1. **Legacy root package retention**: legacy `*.go` root files and `build.ps1 -ClientEntry legacy` remain intact so existing W8/H83/Q83/single-exe regression suites continue passing until final cutover.
2. **Physical multi-machine & external audit (cannot be completed on a single dev host)**: W8/Q83 5–10 physical device (x64/ARM64) 72h field test baseline and independent third-party cryptographic/security audit.
