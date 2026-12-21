# Salp audit — plugin host slice (WASM/builtin/IPC, capability guard, distribution, updater/fallback)

Audit commit: 4991b83. Repo: C:/Users/S3743/AppData/Local/Temp/salp_audit (read-only).
PoCs: `poc/pluginhost-slice/poc_test.go` (run: `go test ./poc/pluginhost-slice/ -v` from repo root; all 10 tests pass, every observation below was executed). Related pre-existing PoC package: `poc/omp_kvscopecheck/` (KV scope + VerifyPeer, also passing).

Scope note: several surfaces in this slice are test-wired only at this commit (no production callers): `Engine.DispatchHTTP`, `SiteCASHost` implementations, `Gateway.RegisterSite`, `webapp.Store`, `IPCRuntime.Serve/Dial`, the UI responder (`ConfigureRuntime` is always called with `ui=nil` at node.go:417, onboarding.go:370,380), `FallbackClient.StartupStage` consumers aside, and the DoH-hint functions. Findings on those paths state the wiring status; the code-level defects still matter because the spec (specs/04, specs/05, specs/06) describes them as production behavior.

---

### [High] PLUGINHOST-1: WASM "execution timeout" is dead — no preemption, no engine-wide exit check; a spinning plugin blocks its caller forever and can freeze the whole process at GC
- Confidence: CONFIRMED
- Location: pkg/pluginhost/wasm/engine.go:52-70 (NewEngine: runtime config is only `WithMemoryLimitPages`, no `WithCloseOnContextDone`), pkg/pluginhost/wasm/engine.go:29-37 (Config.Timeout defaults), pkg/pluginhost/wasm/site_hostfuncs.go:190 (only consumer of `cfg.Timeout`), pkg/pluginhost/wasm/engine.go:97-140 (Instantiate holds `e.mu` across compile+instantiate)
- Attacker model: any COMMUNITY plugin author (WASM artifact), i.e. untrusted code running in the sandbox.
- Mechanism: wazero (metacubex fork v1.11.0) executes generated machine code through a Go-asm trampoline that is *unsafe for async preemption* (their RATIONALE.md §"Why it's safe to execute runtime-generated machine codes..."). Interrupting an in-flight call requires `WithCloseOnContextDone(true)`, which inserts periodic `FailIfClosed` checks; it is disabled by default and NewEngine never enables it. `DispatchHTTP` wraps the handler call in `context.WithTimeout(ctx, e.cfg.Timeout)` (5s default), but without the exit-check opcode the deadline is never observed: a `loop (br 0)` export runs until it returns on its own. Consequences: (1) the calling goroutine + OS thread leak forever per request; (2) because `Engine.Instantiate/Validate/ClosePlugin/Close` all hold `e.mu`, a spinning module *start function* (run during Instantiate under the caller ctx from `Manager.StartPlugin`) blocks every other plugin's install/start/stop; (3) empirically, a leaked spin also blocks Go GC stop-the-world — the test process hung indefinitely on the next 5 MiB allocation after an infinite-loop leak (observed directly; the shipped PoC uses a finite ~1.7e10-iteration loop so the suite completes).
- Evidence: engine.go builds the runtime with `wazero.NewRuntimeConfig().WithMemoryLimitPages(cfg.MaxMemoryPages)` only; `grep cfg.Timeout` → only site_hostfuncs.go:190. wazero config.go:149-170: "WithCloseOnContextDone ... disabled by default"; RATIONALE.md:1505-1534.
- Impact: one malicious site plugin (once DispatchHTTP is wired — the spec and gateway tests show it is the intended production path; at this commit even `_start` at instantiate time is reachable) can pin threads indefinitely, stall all plugin lifecycle operations behind `e.mu`, and freeze the node process at the next GC-triggering allocation.
- PoC: `poc/pluginhost-slice/poc_test.go` — `TestInfiniteLoopBeatsExecutionTimeout` (CONFIRMED: cfg.Timeout=300ms, DispatchHTTP still blocked after 3s) + control `TestCloseOnContextDoneControlInterruptsLoop` (same loop interrupted in 0.3s when the option is enabled). Ran: PASS.
- Fix hint: `wazero.NewRuntimeConfig().WithCloseOnContextDone(true)` in NewEngine (and/or run plugins on an interpreter/epoch-interrupt config); bound start-function execution.

### [Medium] PLUGINHOST-2: CapabilityGuard scope prefix matching has no segment boundary — sibling protocol families bleed into each other's grants
- Confidence: CONFIRMED
- Location: pkg/pluginhost/capabilities.go:96-113 (`Authorize`: `strings.HasPrefix(scope, "/") && strings.HasPrefix(requested, scope)`)
- Attacker model: a plugin whose granted scope is a strict string-prefix of a sibling protocol family; the grant is made by the user/admin via the local API, the exploitation is by the plugin.
- Mechanism: scope `/salp/official/im` authorizes dial/put/pull on `/salp/official/immutable/1.0` (and any `/salp/official/im*`). Within the community namespace the effect is sharper: publisher namespaces are 16-hex prefixes, so a user-granted scope `/pub/3eb1` (intending one publisher) also matches every protocol under `/pub/3eb1<12 more hex>/...` — i.e. *other publishers* whose prefix starts with the same 4 hex chars. The namespace check (`EnforceNamespace`) still bounds the tier, but the user-facing scope restriction is silently wider than written.
- Evidence: PoC output: `scope /salp/official/im authorizes /salp/official/immutable/1.0`; `scope /pub/3eb1 matches full-prefix protocol /pub/3eb1bd439947eb76/other/1.0`.
- Impact: over-permission relative to the granted scope string; cross-publisher dial/mailbox reachability when scopes are granted by prefix.
- PoC: `TestSiblingScopePrefixConfusion` in poc/pluginhost-slice/poc_test.go. Ran: PASS.
- Fix hint: match on `/`-segment boundaries (scope match iff `requested == scope || strings.HasPrefix(requested, scope) && requested[len(scope)] == '/'`), or require scopes to end in `/` or `*`.

### [Medium] PLUGINHOST-3: `EnablePlugin(false)` stops nothing — disabled plugins keep serving inbound streams; WASM plugins then fail to re-enable
- Confidence: CONFIRMED
- Location: pkg/pluginhost/manager.go:620-633 (EnablePlugin: only flips `rec.Enabled`, deletes `started`, persists — no protocol unregister, no runtime close), pkg/pluginhost/manager.go:455-517 (StartPlugin checks `rec.Enabled` only at entry), pkg/transport/mux.go:290-307 (RegisterProtocol rejects duplicates)
- Attacker model: local user/operator disables a plugin (e.g. suspected misbehavior); meanwhile the plugin (and its remote peers) continue.
- Mechanism: after `EnablePlugin(id,false)`, builtin protocol handlers stay registered on the mux and WASM modules stay instantiated — inbound streams are still bridged and host calls still pass the guard (the guard never consults `Enabled`). PoC serves an inbound stream through the still-registered handler of a *disabled* builtin. Conversely, `enable`→`disable`→`enable`→`start` fails for WASM plugins with "already instantiated" (engine.modules still holds it) unless an explicit `stop` intervenes; for builtins it silently "succeeds" only because protocols were never removed.
- Evidence: PoC: disabled plugin "still accepted and served an inbound stream"; code: `Enabled` appears only in StartPlugin/EnablePlugin (grep).
- Impact: "disable" is not a stop — a disabled community plugin keeps receiving and acting; enable/disable cycles wedge WASM plugins.
- PoC: `TestDisabledPluginStillServesInbound` in poc/pluginhost-slice/poc_test.go. Ran: PASS.
- Fix hint: make EnablePlugin(false) call the StopPlugin teardown path (or have StartPlugin refuse + document disable=soft).

### [Medium] PLUGINHOST-4: `MailboxPull` pulls with the node's GLOBAL key while `SelfIdentity` advertises a SCOPED pseudonym — addressed mail is invisible, and the global key leaks through pulled envelopes
- Confidence: CONFIRMED
- Location: pkg/pluginhost/corehost.go:246-268 (MailboxPull: `pub, _ := h.Identity.PublicKey()` → `PullEnvelopes(ctx, protocolID, pub, ...)`), pkg/pluginhost/corehost.go:85-104 (SelfIdentity: community → `ScopedPublicKey("plugin:<pubkey-hex>:<pluginID>")`), pkg/mailbox/store.go:163-198 (inbox keyed by {protocolID, recipientPub})
- Attacker model: not an attacker per se — a correctness/identity-consistency defect affecting community plugins; secondarily a mild identity-linkage issue.
- Mechanism: a community plugin is told (via `salp_self_identity`) that it is the scoped pseudonym P. Senders that address envelopes to P store them under inbox {proto, P}. `MailboxPull` queries inbox {proto, GLOBAL} — so those envelopes are never returned. Meanwhile every envelope sitting in the global inbox carries `RecipientPubKey = globalPub` in the JSON handed back to the plugin, so a community plugin *can* recover the node's global public key despite the scoped-identity promise. All plugins on one node share the global inbox for a given protocol ID (two same-publisher plugins declaring the same protocol ID see each other's envelopes).
- Evidence: PoC output: `pulled envelope ids: [e-global]` while the advertised identity is the scoped key; the scoped-addressed envelope `e-scoped` is missing.
- Impact: functional break (mail to advertised identity undeliverable via pull) + global-key exposure through envelope contents; cross-plugin mailbox sharing on shared protocol IDs.
- PoC: `TestMailboxPullUsesGlobalNotScopedIdentity` in poc/pluginhost-slice/poc_test.go. Ran: PASS.
- Fix hint: pull with the same identity SelfIdentity advertises (scoped for community, global for official), or overwrite `RecipientPubKey` on put and pull consistently.

### [Medium] PLUGINHOST-5: `salp_verify_peer` always answers "admitted" — `LocalCoreHost.Trust` is never wired in production; WASM path also passes no cert
- Confidence: CONFIRMED
- Location: pkg/pluginhost/manager.go:492-499 (StartPlugin builds the host: Identity/Mux/MuxProvider/Mailbox/UIRespondFunc set — Trust never), pkg/pluginhost/corehost.go:106-131 (`VerifyPeer`: `if h.Trust == nil { return true, nil }`), pkg/pluginhost/wasm/hostfuncs.go:104-121 (salp_verify_peer calls `h.VerifyPeer(ctx, peer, nil)` — cert always nil)
- Attacker model: a revoked/misbehaving peer that a plugin would otherwise reject at its own layer.
- Mechanism: production never assigns `host.Trust` (only corehost_test.go does), so every `VerifyPeer` call short-circuits to `(true, nil)` — revoked peers, unknown peers, everything is "admitted". Even when wired, the WASM host function passes `cert=nil`, so the check degrades to `IsRevokedPeer(peerID, nil)` (peer-ID revocation only; cert validity/expiry never checked from the sandbox).
- Evidence: PoC contrast: production-wired host (Trust=nil) admits the peer before AND after `trust.RevokePeer`; Trust-set host flips to false after revocation. Output captured in run.
- Impact: plugin-level admission filtering (spec: "salp_verify_peer → admission status") is inert; plugins cannot distinguish revoked peers, so any plugin-side trust decision based on it is fooled.
- PoC: `TestVerifyPeerIgnoresRevocationWithoutTrustStore` in poc/pluginhost-slice/poc_test.go (plus pre-existing poc/omp_kvscopecheck/kv_test.go). Ran: PASS.
- Fix hint: set `host.Trust = m.trust` in StartPlugin (and pass a real cert through the host function if cert-level checks are intended).

### [Medium] PLUGINHOST-6: KV capability/quota model is broken in production — numeric-scope grants are unusable and the byte quota is never charged
- Confidence: CONFIRMED
- Location: pkg/pluginhost/corehost.go:270-306 (checkKV authorizes with the auto-prefixed key; quota branch gated on `h.KVQuotaBytes > 0`), pkg/pluginhost/capabilities.go:96-113 (Authorize matches scopes as strings; a numeric scope never equals a key), pkg/pluginhost/manager.go:492-499 (KVQuotaBytes never set), pkg/pluginhost/wasm/engine.go:34-35 (engine default `KVQuotaBytes: 1<<20` is dead config — nothing reads `Engine.Config().KVQuotaBytes`)
- Attacker model: a KV-heavy plugin (storage/DoS vector); also users following the documented grant form.
- Mechanism: (a) spec says "byte quotas use a numeric scope", but `checkKV` calls `Authorize(pluginID, "kv:rw", "<pluginID>:<key>")`; a grant `{kv:rw, "1048576"}` matches no key string → every KV call is denied. (b) `Guard.Consume` is only called inside `if h.KVQuotaBytes > 0`, and production never sets KVQuotaBytes → Consume is never invoked, `Guard.usage` stays 0, and KV grows without bound (PoC: 5 MiB write accepted under a 1 MiB numeric scope). The engine's 1 MiB default is never propagated to the host.
- Evidence: PoC output: `numeric-only kv:rw grant denies KV usage: ... lacks kv:rw for "site:counter"`; `5 MiB KV write accepted with 1 MiB numeric quota scope; guard usage stays 0`; control with KVQuotaBytes wired denies at 1 MiB.
- Impact: the documented quota grant form is non-functional; with `*` scopes KV is unbounded in production — a plugin can exhaust node memory/disk-less-but-in-RAM state without limit (and restart silently wipes it — KV is in-memory only).
- PoC: `TestNumericKvGrantUnusableAndProductionQuotaUnbounded` in poc/pluginhost-slice/poc_test.go. Ran: PASS.
- Fix hint: in checkKV, authorize with a key-appropriate scope and always call `Guard.Consume` (numeric scopes as quota, `*`/prefix as access); wire `eng.Config().KVQuotaBytes` (or per-grant numeric scope) into the host.

### [Medium] PLUGINHOST-7: Runtime capability grants are not persisted — restart resurrects the install-time grant set (fail-open)
- Confidence: CONFIRMED
- Location: pkg/node/node.go:866-889 (handlePluginGrant → `d.manager.Guard().Grant` only — record not updated, no persist), pkg/pluginhost/manager.go:139-147 (loadRecords re-grants `rec.GetGrantedCapabilities()`), pkg/pluginhost/manager.go:355-372 + 425-447 (GrantedCapabilities written only at install/register), pkg/pluginhost/manager.go:151-196 (persistLocked writes records as-is)
- Attacker model: an operator who narrows a plugin's grants at runtime (e.g. after reviewing behavior); the resurrection favors the plugin.
- Mechanism: `Guard().Grant` mutates only the in-memory guard. `PluginRecord.GrantedCapabilities` keeps the install-time set and is what `persistLocked`/`loadRecords` round-trip. After a restart, the install-time set is re-granted verbatim: runtime narrowing is lost (broader grants return), and runtime *widening* is lost too (narrower sets revert). PoC: install with `net:dial *`, narrow to `/pub/abc/` at runtime, restart → guard again holds `net:dial *`.
- Evidence: PoC output: `grants after restart: [type:"net:dial" scope:"*"]`.
- Impact: effective capabilities diverge from the operator's latest decision across restarts; the fail-open direction (revived broader grants) is the security-relevant one. Also: handlePluginGrant accepts grants for uninstalled plugin IDs and validates nothing about scope syntax.
- PoC: `TestRuntimeGrantNotPersistedResurrectsInstallGrants` in poc/pluginhost-slice/poc_test.go. Ran: PASS.
- Fix hint: have the grant API write through to `rec.GrantedCapabilities` + persistLocked (and reject unknown plugin IDs).

### [Medium] PLUGINHOST-8: Inbound revocation gossip applies revocations but never purges running plugins; purge depends on outbound sync peers
- Confidence: CONFIRMED (traced end-to-end; no unit PoC — wiring-level)
- Location: pkg/node/node.go:372-380 (gossip protocol handlers → `official.HandleGossipStream` / `revocations.HandleGossipStream` — no manager hook), pkg/updater/official_store.go:135-157 + pkg/updater/revocation.go:130-155 (Apply/Add only touch the trust store), pkg/node/node.go:533-563 (startSyncLoop: `PurgeRevoked` only after OUTBOUND `SyncWithPeer`, and the loop returns early when `len(cfg.SyncPeers)==0`), pkg/node/node.go:1193,1222 (manual API paths do purge)
- Attacker model: any gossiping peer (or the network at large) delivering an emergency revocation to a leaf node.
- Mechanism: spec 05: "online nodes stop the plugin, close its streams and remove its index entry" when a revocation lands. Inbound `OfficialIndexProtocolID`/`RevocationProtocolID` streams call `Apply`/`Add`, which copy hashes/pubkeys into the trust store but nothing calls `Manager.PurgeRevoked`. Running plugins keep running, streams stay open, and their community-index entries remain listed until: (a) the next outbound sync cycle (`startSyncLoop`, requires configured SyncPeers, default 30s) observes `applied`/new revocations, (b) an operator hits the local API, or (c) restart (CheckRevocation at StartPlugin). With no SyncPeers — pure inbound-gossip topology — running revoked plugins are never stopped automatically. Trust-store revocation does block new installs/starts meanwhile.
- Evidence: trace above; `PurgeRevoked` call sites enumerated (node.go:554,557,1193,1222 — none in gossip handlers).
- Impact: delayed "stop the plugin" semantics; a revoked-but-running plugin continues serving streams on nodes without SyncPeers.
- PoC: none (wiring trace). Repro outline: register the gossip handlers on a node with empty SyncPeers, push an official index revoking an installed plugin's hash via the stream protocol, observe `manager.List()` still contains the started plugin.
- Fix hint: after `official.HandleGossipStream`/`revocations.HandleGossipStream` apply changes, invoke `manager.PurgeRevoked` (or have the stores carry a callback).

### [Low] PLUGINHOST-9: Official-index anti-downgrade is defeated while the local floor is 0; seq=0 indexes also overwrite `Current()`
- Confidence: CONFIRMED
- Location: pkg/updater/official_store.go:70-77 (rollback check requires `e.GetSequence() != 0 && s.seq != 0`; floor update also gated on `!= 0`), pkg/updater/index.go:80-122 (VerifyOfficialIndex never requires Sequence != 0; timestamp window is the only freshness check)
- Attacker model: a gossip peer (or a stale mirror of the index stream) feeding old but root-signed indexes to a node.
- Mechanism: (1) A node whose floor is 0 (fresh node, or one that has only ever seen seq=0 indexes) accepts indexes of *any* sequence — the rollback check is skipped while `s.seq == 0` — so a very old index becomes "current" and raises the floor only to its own (low) value. (2) Even with a floor of 5, a root-signed seq=0 index is always accepted and overwrites `Current()` (5→0) without lowering the floor; `Current()` is exactly what the node gossips back (`writeGossip`) and reports (`handleOfficialIndex`), so stale state propagates.
- Evidence: PoC: fresh store + seq=0 index → stale seq=1 accepted; store with floor 5 → seq=0 overwrite accepted, `Current().Sequence == 0`; contrast store with floor 10 rejects seq=3 (ErrReplay).
- Impact: anti-downgrade guarantees hold only after a non-zero index has been applied; gossiped "current" can regress to a stale snapshot. Revocations themselves are additive (never un-applied), which bounds the damage.
- PoC: `TestSeqZeroIndexDefeatsAntiDowngrade` in poc/pluginhost-slice/poc_test.go. Ran: PASS.
- Fix hint: require `Sequence != 0` in VerifyOfficialIndex (or treat seq=0 as floor-lowering), and reject seq=0 overwrites of a higher Current().

### [Low] PLUGINHOST-10: Any admitted publisher can revoke ANY artifact hash — no binding between revoker and the revoked plugin's publisher
- Confidence: CONFIRMED (traced)
- Location: pkg/updater/revocation.go:64-114 (VerifyPublisherRevocation: checks signer's own cert/subject/signature + hash shape + timestamp window; nothing ties `rec.PublisherPubkey`/PluginID to the original plugin's publisher), pkg/updater/revocation.go:246-266 (Add: keyed by artifact hash only → `trust.RevokeHash`), pkg/updater/revocation.go:130-155 (gossip accepts from any peer)
- Attacker model: any single admitted publisher (valid AdmissionCert), malicious or compromised.
- Mechanism: a `PublisherRevocation` record is self-contained: {plugin_id, version, artifact_sha256, publisher_pubkey, cert, nonce, ts} signed by that publisher. Verification never looks up who published the referenced plugin — the record carries no reference to it. So publisher M signs {plugin_id: V's plugin, artifact hash: V's artifact, M's key} → every node that gossips it accepts, `RevokeHash` marks V's artifact, and `PurgeRevoked` stops/removes V's plugin network-wide; republishing the same hash then fails `CheckRevocation` at install. The spec frames revocation as publisher self-revocation ("salp plugin revoke ... publishes a publisher-signed revocation record"), which the code does not enforce.
- Evidence: trace; `VerifyPublisherRevocation` has no plugin-manifest lookup; index_test.go's own test signs with the plugin's own publisher but nothing enforces it.
- Impact: one compromised publisher key can grief (stop + permanently hash-block) any other publisher's plugin on all nodes; blast radius is one key but network-wide.
- PoC: none (trace). Trivial repro: sign a revocation for another publisher's artifact hash with your own key; `RevocationStore.Add` accepts.
- Fix hint: include the original plugin's publisher pubkey (or manifest hash) in the signed record and require it to match the revoker — or require the official roots for cross-publisher revocations.

### [Low] PLUGINHOST-11: CommunityGuard validation gaps — entry-cert revocation unchecked, empty artifact hashes accepted, global first-seen-wins hash registry
- Confidence: CONFIRMED (traced)
- Location: pkg/updater/community.go:110-174 (Validate), :176-207 (Add: `seenHashes` global, `seenNonces` per publisher+nonce), pkg/pluginhost/trust.go:135-160 (CheckRevocation checks manifest cert, not entry cert)
- Attacker model: a spamming/griefing publisher; also legitimate publishers colliding on content.
- Mechanism: (a) Validate checks the ENTRY cert for validity + subject match + `IsRevokedPeer`, but cert-fingerprint revocation (`IsRevokedCert`) is only enforced later against the MANIFEST's cert in pluginhost.CheckRevocation — an entry whose own AdmissionCert was revoked by fingerprint still enters the index (install then fails if the manifest carries the same cert; index noise either way). (b) Validate does not require a non-empty `manifest.artifact_sha256` (install fails later with ErrArtifactMismatch) nor the protocol namespace/runtime type (install catches those). (c) `seenHashes` is global and first-seen-wins: any publisher can pre-register trivial artifact hashes and permanently block other publishers from ever publishing those bytes (revocation does not clear seenHashes; two publishers with identical artifacts — second is rejected forever).
- Evidence: trace of Validate/Add; `seenHashes` map has no publisher dimension.
- Impact: index churn/griefing; mild. Nonce replay and per-publisher daily limits themselves hold across restarts (AcceptLoaded re-registers nonces/hashes — verified in index_test.go).
- PoC: none (trace).
- Fix hint: check `IsRevokedCert(e.AdmissionCert)` in Validate; require non-empty artifact hash + namespace conformance at guard level; consider per-publisher hash registries or first-party-only hash claims.

### [Low] PLUGINHOST-12: Rate-limit window accounting trusts attacker-chosen timestamps and never prunes on reload
- Confidence: CONFIRMED (traced)
- Location: pkg/updater/community.go:190-207 (Add prunes by wall-clock `now`), :211-231 (AcceptLoaded appends `time.Unix(published_at)` unpruned and unbounded), :110-174 (Validate never bounds `published_at` against now)
- Attacker model: a publisher choosing `published_at` freely inside signed entries; a node whose clock jumps.
- Mechanism: forward clock jumps prune the 24h window early (quota refills before 24h of wall-clock publishing); `AcceptLoaded` places reload-time quota entries at the attacker-chosen `published_at` (future-dated entries occupy slots for `ts-24h` into the future; past-dated ones are pruned), and never prunes, so `publishTimes` grows with the publisher's lifetime history. Nonce/hash replay state itself is correctly persisted via OpenIndexStore→AcceptLoaded.
- Evidence: trace; AcceptLoaded has no cutoff loop (unlike Add's `kept` pruning).
- Impact: modest rate-limit distortion around restarts/clock skew; unbounded (but small) memory growth.
- PoC: none (trace).
- Fix hint: clamp `published_at` to [now-24h, now+ε] in Validate; prune in AcceptLoaded.

### [Low] PLUGINHOST-13: Persisted official index older than 365 days fails node startup; late-gossiped revocation records are rejected
- Confidence: CONFIRMED (traced)
- Location: pkg/updater/index.go:113-121 (timestamp window: reject if `ts.Before(now-365d)` or `ts.After(now+24h)`), pkg/updater/official_store.go:55-61 (Open re-verifies persisted index with time.Now()), pkg/node/node.go:268-271 (open error is fatal: `return nil, err`), pkg/updater/revocation.go:104-108 (same window for revocation records)
- Attacker model: nobody — availability defect; roots simply stopped re-publishing the index.
- Mechanism: `OpenOfficialIndexStore` re-verifies the persisted index through the full `VerifyOfficialIndex`, including the freshness window. An index persisted more than a year ago (or clock-skewed) makes node construction fail until the file is removed. The same window makes a publisher-signed revocation record older than 365 days inadmissible on new peers (existing peers keep it via unverified reload).
- Evidence: trace; node.go treats the open error as fatal.
- Impact: node fails to start on stale-but-valid persisted state; recovery is manual file deletion.
- PoC: none (trace).
- Fix hint: skip the freshness window when re-verifying persisted state (verify signatures only), or degrade to a warning.

### [Low] PLUGINHOST-14: Fallback staging inconsistency — CheckAndRecover stages an artifact nothing will ever apply
- Confidence: CONFIRMED (traced)
- Location: pkg/updater/fallback.go:449-460 (stages `StageDir/salp-core-seq-<seq>.bin`, no staged.json), pkg/updater/startup.go:105-123 (StartupStage stages `salp-core-<seq>-<hash>.bin` + writes staged.json), pkg/updater/apply.go:34-37 + 82-108 (LoadStagedUpdate derives the hash-suffixed name and requires staged.json)
- Attacker model: an operator relying on the recovery CLI path (`handleFallbackRecover` → CheckAndRecover) expecting the staged binary to be applied.
- Mechanism: the two staging flows disagree on file naming and metadata. CheckAndRecover's staged file (`salp-core-seq-N.bin`) is never referenced by LoadStagedUpdate (which derives `salp-core-<seq>-<sha>.bin`), so the recovery-staged artifact is orphaned until overwritten; sequence-equal bundles with different content also overwrite each other's seq-named files (VerifyFallbackBundle admits `Sequence == localSeq`). The StartupStage path is self-consistent (hash in filename, staged.json written, Lstat'd regular-file + size + hash re-verification in verifyStagedFile).
- Evidence: trace of both staging paths vs LoadStagedUpdate's derivation.
- Impact: recovery flow stages bytes that the apply flow ignores; minor confusion/wasted download.
- PoC: none (trace).
- Fix hint: unify on stagedBinaryPath + writeStagedMetadata in CheckAndRecover.

### [Low] PLUGINHOST-15: IPC runtime hardening gaps (currently unwired — no production Serve/Dial caller)
- Confidence: CONFIRMED (traced; code-level gaps real, production reachability nil at this commit)
- Location: pkg/pluginhost/runtime_ipc_unix.go:14-28 (default endpoint `/tmp/salp-<name>.sock`; `os.Remove` before listen; chmod 0600 AFTER bind), pkg/pluginhost/runtime_ipc_windows.go:19-27 (SD only when `user.Current().Uid` resolves; else winio defaults admit SYSTEM/Administrators), pkg/pluginhost/runtime_ipc.go:34-77,113-139 (token: caller-supplied string, constant-time compare, 1024-byte cap, 5s deadline — all sound), pkg/pluginhost/manager.go:509-513 (StartPlugin NATIVE_IPC only checks tier — never spawns/connects)
- Attacker model: another local user (unix) or another local process (windows) racing or sniffing the endpoint.
- Mechanism: (1) unix: between `net.Listen` and `os.Chmod(0600)` the socket has umask-default perms (brief world-connect window); `os.Remove(endpoint)` before bind lets a /tmp attacker pre-create a symlink/dir (DoS or misplacement; symlink target itself is not clobbered because bind resolves to the link). (2) windows: if `user.Current()` fails, the pipe falls back to default security (SYSTEM + Administrators full access) instead of the current-user-only SD. (3) The one-time token's entropy is entirely the caller's — no production caller generates it; `Serve`/`Dial` have no production invocations (StartPlugin's NATIVE_IPC case only gates the tier and marks started).
- Evidence: trace; grep for `.Serve(`/`.Dial(` on the IPC runtime → tests only.
- Impact: latent; if wired as-is, same-user processes are the real boundary and the token must be high-entropy (recommend ≥128 bits from crypto/rand, delivered via fd inheritance or 0600 file, not argv/env).
- PoC: none (trace; security_test.go TestIPCRuntimeTokenAuthentication covers the handshake mechanics).
- Fix hint: chmod via umask-safe creation or set the SD at listen time; fail closed (error) instead of default SD when the user SID cannot be resolved; generate the token in the wiring layer.

### [Low] PLUGINHOST-16: UI reverse proxy — unwired in production, and no request-ownership check when wired
- Confidence: CONFIRMED (traced)
- Location: pkg/node/node.go:417, pkg/node/onboarding.go:370,380 (`ConfigureRuntime(..., nil)` — ui always nil in production), pkg/pluginhost/corehost.go:318-333 (UIRespond: checks `ui:mount` with literal `"*"` scope, then forwards requestID untouched), pkg/pluginhost/wasm/hostfuncs.go:266-283 (salp_ui_respond)
- Attacker model: plugin A responding to plugin B's UI request (if/when wired).
- Mechanism: `UIRespondFunc(ctx, requestID, status, body)` receives the plugin-supplied requestID with no ownership validation — whether the request was issued to this plugin is up to whatever `m.hostUI` does (nothing in-repo consumes it in production since it is always nil). Also `Authorize(pluginID, "ui:mount", "*")` requires the literal `"*"` scope (any narrower scope string fails), and the body is bounded only by the 16 MiB host-function read cap.
- Evidence: trace; all three production ConfigureRuntime call sites pass nil.
- Impact: dormant; when wired, add requestID→plugin ownership tracking in the responder.
- PoC: none (trace).
- Fix hint: the UI responder should map requestID→issuing plugin and reject foreign IDs.

### [Info] PLUGINHOST-17: Mailbox put accepts caller-controlled envelope fields; no byte cap in the store
- Confidence: CONFIRMED (traced)
- Location: pkg/pluginhost/corehost.go:216-244 (MailboxPut: protocol double-unmarshal + mismatch check, SenderPubKey overwritten with publisher key — anti-spoof OK; RecipientPubKey/EnvelopeID/ExpireAt/ReplicaPeers all caller-supplied), pkg/mailbox/store.go:132-161 (PutEnvelope: field-presence checks, idempotent same-ciphertext replay, per-recipient 1024 / total 100000 envelope caps — but no ciphertext byte cap), pkg/pluginhost/wasm/hostfuncs.go:170-184 (WASM path caps envelope JSON at 16 MiB via readGuestBytes)
- Attacker model: a plugin crafting envelopes.
- Mechanism: positives first — sender is never spoofable (overwritten), protocol must be namespace+scope valid on both the JSON meta and the typed envelope, envelope-ID replay is idempotent-for-identical-ciphertext and erroring otherwise. Residual: `ReplicaPeers` (arbitrary peer-ID list) rides in the envelope and is preserved through replication — plugin-controlled topology metadata visible to relays/recipients; official plugins with an empty publisher key produce envelopes with empty `SenderPubKey` (PutEnvelope does not require a sender); the store caps counts, not bytes (WASM path's 16 MiB cap is the only byte bound; the IPC/gRPC CoreHost path would be uncapped if wired).
- Evidence: trace above.
- Impact: minor metadata exposure and unbounded-byte risk on non-WASM host paths.
- PoC: none (trace).
- Fix hint: validate/limit ReplicaPeers length and ciphertext size in PutEnvelope; require non-empty sender.

### [Info] PLUGINHOST-18: Chunk-total budget assumes 1 MiB chunks while the chunk store allows 4 MiB
- Confidence: CONFIRMED (traced)
- Location: pkg/updater/community.go:127-135 (`chunkTotal += 1 << 20` per hash regardless of real size), pkg/node/node.go:264 (OpenChunkStore(dir, 4<<20)), pkg/updater/chunks.go:139-152 (Assemble: no independent total cap), internal/appctl/plugin_dev.go:518,574 (official pack tool uses 1 MiB — consistent with the guard)
- Attacker model: a community publisher choosing larger chunk splits.
- Mechanism: the guard bounds chunk COUNT at 64 (via 1 MiB accounting vs 64 MiB default limit), but each stored chunk may be up to 4 MiB, so a gossiped entry can force up to 256 MiB of assembly in memory — 4× the nominal MaxChunkTotalBytes. Assemble itself has no cap.
- Evidence: trace; node wires 4 MiB chunks.
- Impact: memory overshoot bounded by 64×4 MiB; low.
- PoC: none (trace).
- Fix hint: account actual chunk sizes (fetch headers) or size-limit Assemble.

### [Info] PLUGINHOST-19: Site/CAS/webapp surfaces are test-wired only at this commit
- Confidence: CONFIRMED (traced)
- Location: pkg/pluginhost/wasm/site_hostfuncs.go (SiteCASHost; only implementation in-repo is gateway_test.go's adapter → all `salp_cas_*`/`salp_kv_scan`/`salp_http_*` host functions return -1 in production), pkg/pluginhost/wasm/site_hostfuncs.go:136 (DispatchHTTP — no production caller), pkg/gateway/http_gateway.go:148 (RegisterSite — no production caller), pkg/pluginhost/webapp/package.go (Store — no production caller), pkg/node/node.go:417 (ui=nil)
- Attacker model: n/a until wired.
- Mechanism: noted for completeness so Main does not double-count: the sandboxed-iframe site path (writeIsolatedSiteResponse: sandbox="" iframe for community HTML, unforgeable X-Salp-Trust-Tier set after plugin headers, CSP, relative-only redirects, cookie domain filter) looks sound in the gateway slice, and the webapp package signs the full manifest (format/id/version/name/html-sha256) with domain separation `salp.static-web-app.v1\0` and DisallowUnknownFields on load — no finding there. The declared capability types `net:listen`, `quota:hook`, `ui:local_site`, `http:public_site`, `cas:rw` are never checked by any guard call (grep: only NetDial/MailboxPut/MailboxPull/KVRW/UIMount appear in enforcement); inbound builtin stream delivery is namespace-checked but capability-unchecked, and WASM plugins have no inbound path at all.
- Evidence: greps + traces enumerated.
- Impact: dead capability types today; when the site surfaces are wired, remember they will need real enforcement.
- PoC: none (trace).
- Fix hint: wire or drop the unused capability types; check net:listen on inbound registration.

---

## Focus-area answers

1. **地址泄露 (address leakage)** — No finding of mine beyond documented behavior, with one minor note (PLUGINHOST-17): WASM plugins get zero filesystem mounts (WASI instantiated without preopens/args/env; module config has no WithFS/WithDir/WithStdout — verified in engine.go:56-70,124-133), no raw sockets (preview1 has no socket API), and host functions return only int32 codes — no host paths leak through plugin-visible errors. Fallback mirror URLs are signed (v1 canonical covers ArtifactURLs/WebSeedBaseURLs; v2 covers them inside FallbackArtifact), DoH hints are root-signed over seq|url, mirror order is reshuffled per call (anti-fingerprinting), and every redirect hop is re-validated HTTPS. PLUGINHOST-17 (caller-controlled ReplicaPeers riding in envelopes) is the only plugin-side topology-metadata leak I found.

2. **身份泄露 (identity leakage)** — PLUGINHOST-4 (MailboxPull uses the global key while SelfIdentity advertises a scoped pseudonym; pulled envelopes also expose the global RecipientPubKey to community plugins) and PLUGINHOST-5 (verify_peer inert, so plugins cannot correlate admission state). Positives verified: community plugins get a per-(publisher,plugin) HKDF-scoped pseudonym — the node's global public key is NOT handed to them by SelfIdentity, and the private key/seed is never exported (scoped.go derives from the seed without exposing it); official plugins intentionally get the global identity (documented). No other correlatable-metadata leak found in this slice.

3. **恶意刷贡献值 (contribution farming)** — Guard-side quota enforcement is broken (PLUGINHOST-6): numeric-scope kv:rw grants are unusable and Guard.Consume is never called in production, so plugin-driven resource accounting via the capability guard is inert; KV is also in-memory-only (restart resets). The ledger's byte billing (QuotaHook registered at node.go:298 and builtin_no_plugins.go:23) is the actual charging path and belongs to the LedgerStorageAudit slice; from the plugin-host side the `quota:hook` capability type is declared but never checked (PLUGINHOST-19). No forgery/replay vector found in the distribution-side contribution inputs (index nonces persist across restarts via AcceptLoaded — verified).

4. **插件攻击 (plugin attacks)** — The core of this slice: PLUGINHOST-1 (unbounded WASM execution — the timeout is dead config; thread pinning + engine-mutex stall + GC freeze), PLUGINHOST-2 (scope prefix sibling confusion), PLUGINHOST-3 (disable≠stop), PLUGINHOST-8 (inbound revocation gossip never purges), PLUGINHOST-10 (any publisher can revoke any hash), PLUGINHOST-11/12 (community-guard validation and rate-window gaps), PLUGINHOST-9 (seq=0 anti-downgrade hole), PLUGINHOST-13 (stale-index startup failure), PLUGINHOST-14 (orphaned recovery staging), PLUGINHOST-15 (IPC gaps, currently unwired). Trust-tier forgery checks PASSED: the canonical manifest covers every behavior-affecting field (including artifact_sha256/size and agent_tools — a distribution MITM cannot swap the artifact or capabilities without breaking the 2/3-root or publisher signature), official threshold math ceil(2n/3) is correct with duplicate-root dedup via AddRoot, chunk hashes are verified on read (Get) and the assembled artifact is re-verified against the signed manifest hash before install (node.go handleCommunityInstall), and revocation is enforced at install AND start (CheckRevocation in both paths).
