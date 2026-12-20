# Salp Cryptography Standardization Plan

> 历史快照。文件路径、功能与测试记录仅适用于当时的实现。当前版本请查阅[项目状态](../STATUS.md)。

Status: evaluation / migration planning. This document tracks the concrete
standardization work requested by the Salp 2.0 plan (step 11).

## 1v1 session layer (Noise / standard Double Ratchet)

Current state:
- Root `ratchet.go` implements a double-ratchet state machine; pure KDF and
  canonical header helpers have moved to `plugins/im/ratchet.go`.
- PQ bootstrap uses hybrid KEM material already carried in the identity layer.
- Skipped message keys are bounded (`MaxRatchetSkippedKeys = 64`) and zeroed
  on session clear.

Standardization targets:
1. Map existing handshake/header semantics onto Noise protocol patterns
   (e.g. XX / IX) or an RFC-style double-ratchet specification.
2. Preserve the existing wire version gate (`RatchetProtoVersion = 3`), add a
   new versioned header rather than silently changing canonical bytes.
3. Keep `admission_cert` / Ed25519 identity binding explicit in the handshake
   prologue and reject unknown critical version fields.
4. Equivalence tests: same plaintext/AAD/nonce inputs must produce the same
   canonical header and key schedule as the current implementation before
   switching production paths.

## Group encryption layer (MLS / RFC 9420)

Current state:
- Group keys are wrapped per member and events carry epoch/key-rotation data;
  history is delivered to late members through explicit replenishment paths.
- Voice frames bind group ID, epoch, sequence, sender key and timestamp in
  AES-GCM AAD (`plugins/voice`).

Standardization targets:
1. Evaluate MLS ciphersuites compatible with Salp's Ed25519 identity and
   X25519/ML-KEM-768 hybrid material.
2. Model member add/remove/commit as signed group events; map epoch and
   key schedule to MLS epoch.
3. Keep late-member invite bootstrap as an explicit signed replayable bundle
   until MLS external proposals are adopted.
4. Test vectors: member join, member removal, out-of-order application,
   epoch rollback rejection and key deletion after removal.

## Plugin cryptography (Salp 2.0)

- Official plugin manifests: 2/3 offline root signatures over canonical
  manifest bytes (`pkg/pluginhost/trust.go`).
- Community plugins: publisher `AdmissionCert` + Ed25519 `publisher_sig`,
  namespace bound to `/pub/<publisher_pubkey_prefix>/*`.
- Revocations: official emergency lists (`OfficialIndexEntry`) and publisher
  self-signed `PublisherRevocation` records (`pkg/updater/revocation.go`).
- A/B official plugin slots verify artifact SHA-256 and size before activation
  (`pkg/updater/plugin_slots.go`).

## Sandbox security boundary

- wazero runtime with memory page cap, module config without preopened host
  filesystem, no host argv/env injection.
- WASI (`wasi_snapshot_preview1`) is provided with no filesystem mounts so Go/
  Rust `wasip1` plugins can resolve imports without host file access.
- All host capabilities go through `CoreHost` / `LocalCoreHost` and
  `CapabilityGuard`: protocol namespace checks, capability scope checks,
  per-plugin KV prefixing, byte quota accounting and mailbox protocol binding.
- IPC uses Unix socket mode 0600 or Windows Named Pipe with current-user ACL,
  plus a one-time startup token verified in constant time.

## Audit readiness checklist

- [x] Implemented standardized `Noise_XX_25519_AESGCM_SHA256` and
      `Noise_IK_25519_AESGCM_SHA256` (`plugins/im/noise.go`) plus
      RFC 9420 aligned `MLSGroup` epoch key schedule & forward-secret member
      removal (`plugins/im/mls.go`).
- [x] Provide reproducible test vectors in `specs/vectors/` (including
      `noise_mls_vectors.json`, `ed25519.json`, `admission_cert.json`,
      `invite.json`, `envelope.json`, `plugin_manifest.json`).
- [x] Run `go vet ./...` and full `go test ./...` against the current commit.
- [ ] Submit frozen tag and `docs/CRYPTO_AUDIT_SCOPE.md` to an independent
      third-party auditor (external human audit cannot be self-performed).
