# Audit slice: ledger-storage-slice

Target: salp @ 4991b83 (C:/Users/S3743/AppData/Local/Temp/salp_audit)
Scope: plugins/ledger, pkg/routing (shaper/quota/router), pkg/cas, plugins/drive,
plugins/socks5, plugins/tunnel, plugins/voice, examples/salp-echo-wasm, examples/salp-site-wasm.
PoC module: `poc/ledger-storage-slice/` — `go test -v ./...` → 9/9 PASS (ran on windows/arm64, go1.27.4).

### [High] LEDGERSTORAGE-1: Signed transfers have no replay dedup and no global settlement — one signature is re-credited on every ledger it touches
- Confidence: CONFIRMED
- Location: plugins/ledger/service.go:82-97 (applySignedTransfer), plugins/ledger/ledger.go:59-77 (Transfer), plugins/ledger/plugin.go:17 (kv:rw advertised but Service never persists anything)
- Attacker model: a malicious receiver, relay, or the sender themself: anyone who can observe or re-deliver a signed ContributionTransfer frame to any node's ledger service (builtin protocols are reachable by ANY admitted peer once the plugin is started; pkg/pluginhost/manager.go:249 builtinProtocolHandler is a raw byte pipe with no per-peer ACL).
- Mechanism:
  1. applySignedTransfer validates only: amount bounds (0, 500000], timestamp skew ±600s, sender Ed25519 signature. There is NO TransferID nonce/dedup store (no kv usage at all; balances are in-memory maps, lost on restart).
  2. Within the 1200s validity window the identical signed frame can be replayed N times; each replay re-runs Transfer(From,To,amount). The only bound is the sender's balance on THAT ledger (PoC: 3 replays credit receiver 3×; 4th fails "have 0 need 500000").
  3. Ledgers are per-node with no global settlement: the same signature delivered to N nodes' ledgers is credited on all N independently. One signature minted 2×500000 network-wide in the PoC while being signed once.
- Evidence: `skew := time.Now().Unix() - req.Timestamp; if skew < -600 || skew > 600 {reject}` then `return s.Ledger.Transfer(req.FromPub, req.ToPub, req.AmountCents)` — no ID check between them.
- Impact: contribution inflation (double/triple counting of one signed payment); cross-node totals diverge from signed reality; "balance" is per-ledger fiction, so a sender can be drained on one ledger while still rich on another.
- PoC: poc/ledger-storage-slice/poc_test.go TestReplaySameTransferNCredited, TestSameTransferCreditedOnTwoNodes, TestNoPerPeerRateCap — all ran, PASS.
- Fix hint: persist a bounded TransferID dedup set (the advertised kv:rw scope) and check it in applySignedTransfer; document per-node ledger semantics or add a settlement step.

### [Medium] LEDGERSTORAGE-2: Routing billing is dead code — CheckQuotas has zero production callers; shaper foreground detection never fed; ledger never charges real traffic
- Confidence: CONFIRMED
- Location: pkg/routing/router.go:227 (CheckQuotas — only callers repo-wide are router_test.go:67,70,76 and ledger_test.go:62,65); pkg/node/node.go:297-298 (registers shaper + ledger hooks on the router, never invoked); pkg/routing/shaper.go:101 (RecordForegroundEgress — no production caller); pkg/node/node.go:758 (shaper Snapshot → local /traffic debug endpoint only)
- Attacker model: any peer using the network — nobody is charged for anything.
- Mechanism: Router.CheckQuotas is the only method iterating registered QuotaHooks, and no production code path calls it. Therefore: (a) Ledger.Allow never fires → flows are never charged from balances; (b) IdleUploadShaper.Allow never fires → relay pacing is not enforced on any data path; (c) RecordForegroundEgress is never called → fgWindowBytes stays 0 → the shaper always believes the node is idle and allows the full maxRelayRatio continuously; (d) the shaper's TotalRelayedBytes feeds only the local Snapshot/UI, never the ledger.
- Evidence: `rg "CheckQuotas" --type go` → definition + 5 test call sites, nothing else. `rg "RecordForegroundEgress" --type go` → shaper.go + router_test.go only.
- Impact: the entire "contribution ledger + quota policy" system is aspirational in this build: senders pay nothing, relays earn nothing, and (answering hunt question 1d) a malicious relay CANNOT over-claim bytes because there is no relay byte-reporting path into the ledger at all — the question is moot until CheckQuotas gets a caller. Whoever wires it must also decide whose peerID is charged (caller-supplied) — a future relay could then over-report.
- PoC: not needed (absence proven by repo-wide grep); behavior of the hooks themselves exercised by ledger_test.go.
- Fix hint: call CheckQuotas on the relay/forward path with the forwarding peer's bytes, and feed RecordForegroundEgress from the local egress counters.

### [Medium] LEDGERSTORAGE-3: Drive wire protocol — any peer lists every group's records, reads any chunk cross-group, and grows memory unbounded with no billing
- Confidence: CONFIRMED
- Location: plugins/drive/service.go:196-224 (handleWire list/get_chunk/put_chunk), service.go:100-103 (global chunks map), service.go:151-160 (record overwrite on identical content), service.go:163-175 (DeleteFile leaves orphan chunks); pkg/pluginhost/manager.go:249-282 (builtin pipe carries no peer identity)
- Attacker model: any admitted overlay peer once the drive plugin is started via the local API (node.go:910/1148/1365 StartPlugin). Drive has no Authorize callback (unlike socks5/tunnel), and the builtin runtime cannot even see stream.PeerID() (net.Pipe), so per-peer policy is structurally impossible for it.
- Mechanism: op=list returns ALL FileRecords regardless of group (name, group_id, size, sha256, chunk hashes, replica plan, created_at). op=get_chunk serves any chunk by hash — the chunk map is global, group scoping exists only on file records, so a peer who reads team-beta's listing can fetch team-beta's chunks. op=put_chunk accepts ≤~3MiB frames into an unbounded map (no cap, no eviction, no billing since CheckQuotas is dead); DeleteFile removes the record but never the chunks. Re-storing identical content under a new group flips the record's GroupID (fileID=sha256(data), name/group not part of the ID).
- Evidence: PoC output — list leaked both `team-alpha` and `team-beta` records; cross-group get_chunk returned data; 200 unique put_chunks accepted; GroupID flipped to team-gamma.
- Impact: metadata leak (filenames are user-identifying), cross-group content read by hash, unbounded memory growth (DoS vector from a single malicious peer), no GC.
- PoC: TestDriveWireLeaksAllGroupsAndUnbounded — ran, PASS.
- Fix hint: scope list/get by an optional group_id parameter, cap the chunk map (or bill via the quota hook), and delete orphaned chunks on DeleteFile.

### [Low] LEDGERSTORAGE-4: Quote/Allow int64 overflow flips charge sign — big flows can become free or CREDIT the balance
- Confidence: CONFIRMED
- Location: plugins/ledger/ledger.go:84-93 (Quote: `(bytes + bytesPerMiB - 1) / bytesPerMiB` then `price * mib`), ledger.go:110-124 (Allow: `if cost == 0 { return nil }` then `balances[peerID] -= cost`)
- Attacker model: flow originator choosing byte counts; operator setting prices via SetCost (any non-negative int64 accepted).
- Mechanism: (1) price×mib can overflow to exactly 0 → flow becomes free (PoC: price 2^62 × 4MiB → cost 0 → Allow succeeds uncharged). (2) bytes just under 2^63 wrap `bytes + MiB - 1` negative → negative mib → with price 2^21+1 the cost goes negative → Allow's `balance < cost` check passes trivially and `balance -= cost` CREDITS the peer (PoC: balance 100 → 8796093022308). (3) mid-range overflow yields garbage-but-positive costs (PoC: MaxInt64-byte flow "costs" 2^62). Refund is unpaired: it re-quotes and credits with no charge linkage, so a caller can refund more than was ever charged (PoC: refund of 2 MiB against zero prior charge mints 2 units).
- Evidence: PoC logs above; Transfer itself is safe (amounts ≤500000, single-lock atomic check-before-mutate, from==to no-op).
- Impact: with operator-configured extreme prices, billing inverts; rounding is ceil (favors the payee) so fragmented small flows cost strictly more than one big flow — payer disadvantage grows with fragmentation.
- PoC: TestQuoteOverflowInvertsCharge — ran, PASS.
- Fix hint: saturate Quote at MaxInt64 (check overflow on both the MiB sum and the product) and reject negative cost in Allow.

### [Low] LEDGERSTORAGE-5: Transfer Ack binds no transfer timestamp and is never freshness-checked — an ack replayed years later still verifies
- Confidence: CONFIRMED
- Location: plugins/ledger/transfer.go:29-37 (ContributionTransferAck), transfer.go:60-70 (CanonicalAckBytes — signs TransferID, FromPub, ToPub, AmountCents, and the ACK's own Timestamp only), transfer.go:113-123 (Ack.Verify — signature + ToPub match, no skew/timestamp check at all)
- Attacker model: receiver (who chooses the ack timestamp freely) or anyone replaying a captured ack as proof-of-acceptance.
- Mechanism: the ack does not include the transfer's Timestamp, so it cannot prove WHEN the transfer occurred; two transfers with the same ID/amounts but different timestamps admit the identical ack payload. Ack.Verify performs no timestamp/skew validation, so an ack signed ten years ago verifies today (PoC). The receiver may also backdate or future-date the ack at signing time.
- Evidence: PoC: ack with ts = now−10y verifies; CanonicalAckBytes prefix identical for ts=1 vs ts=2.
- Impact: weak non-repudiation/freshness semantics if acks are used as payment-delivery proof; a stale ack is indistinguishable from a fresh one.
- PoC: TestAckReplayForeverValid — ran, PASS.
- Fix hint: include the transfer's timestamp in CanonicalAckBytes and add a skew check in Ack.Verify.

### [Low] LEDGERSTORAGE-6: Wire validation path is more lenient than Verify() — Version is not even in the signed bytes
- Confidence: CONFIRMED
- Location: plugins/ledger/transfer.go:46-58 (CanonicalTransferBytes omits Version), transfer.go:100-111 (Verify: Version==1, non-empty IDs, From!=To), service.go:82-97 (applySignedTransfer checks only amount/skew/sig)
- Attacker model: sender crafting frames; future consumers assuming Verify() semantics.
- Mechanism: applySignedTransfer (the only production validation path — Verify() has zero non-test callers repo-wide) accepts Version=2 (PoC) and A→A self-transfers as ok:true no-ops (PoC), and tolerates empty TransferID; Verify() rejects both. Version is excluded from the canonical signing payload, so it can be mutated without invalidating the signature.
- Evidence: PoC: wire accepted Version=2 and A→A while Verify() rejected both; zero-amount rejected on both paths (consistent).
- Impact: validation divergence between the two entry points; harmless today, a trap for the next consumer.
- PoC: TestWirePathMoreLenientThanVerify — ran, PASS.
- Fix hint: make applySignedTransfer call Verify() (or share one validator) and add Version to the canonical bytes.

### [Low] LEDGERSTORAGE-7: Voice frames — sender signature never verified (identity forgeable), frames replayable, and the shipped builtin wiring makes protocol ingestion dead
- Confidence: CONFIRMED
- Location: plugins/voice/voice.go:110-124 (CanonicalFrameBytes — defined, ZERO callers repo-wide), plugins/voice/service.go:117-168 (IngestFrame trusts frame.SenderPub/SenderName/Timestamp; no seq monotonicity or dedup), pkg/node/builtin_official_plugins.go:29-31 (builtin keyResolver always returns (nil,false))
- Attacker model: any room-key holder on the voice protocol stream (frames arrive over /salp/official/voice/1.0 from any admitted peer — voice has no Authorize and no peer identity in the builtin pipe).
- Mechanism: IngestFrame decrypts with the shared room key and never checks SigB64; because the AEAD AAD is computed from the CLAIMED SenderPub/Timestamp, the forger is self-consistent, so any key holder can publish frames as anyone (PoC: frame with empty SigB64 claiming the victim's pub+name ingested). Identical frames replay freely (no seq dedup; latestSeq only rises). Separately, in the shipped desktop build the resolver passed at construction always returns false, so EVERY protocol frame fails with "room key unavailable" — the voice protocol is dead for frames; only HTTP room management (join/leave/mute/rooms) works.
- Evidence: PoC logs; `rg "CanonicalFrameBytes" --type go` → definition only.
- Impact: sender identity is advisory only within a room; replayed audio frames accumulate in the 128-frame ring (memory bounded); metadata (SenderPub, SenderName, GroupID, ts, bucket_size) is plaintext-visible to room members and relays — content is AES-GCM encrypted (fine).
- PoC: TestVoiceForgedSenderAndReplay — ran, PASS.
- Fix hint: verify SigB64 against SenderPub in IngestFrame (CanonicalFrameBytes already exists) and wire a real room-key resolver.

### [Low] LEDGERSTORAGE-8: Example template patterns — unescaped path reflection and a racy counter in salp-site-wasm (salp-echo-wasm is clean)
- Confidence: CONFIRMED (code reading; gateway mitigation traced)
- Location: examples/salp-site-wasm/main.go:56-77 (path reflected into HTML via fmt.Sprintf without escaping; views counter get→Atoi→++→put is non-atomic; 32-byte read buffer truncates longer counters), pkg/gateway/http_gateway.go:514-517 (non-official CSP `script-src 'none'`), :560 (`sandbox=""` srcdoc iframe)
- Attacker model: remote site visitor crafting request paths; the example is the template community plugins copy.
- Mechanism: `Path: %s` reflects the raw request path into the HTML document. Exploitability is limited by the gateway: non-official sites get CSP script-src 'none' and a fully sandboxed (`sandbox=""`) iframe, so injected markup can deface/restyle but not execute scripts. The views counter races under concurrent requests (lost updates) and silently resets if the stored counter exceeds the 32-byte read buffer.
- Evidence: code trace; examples/salp-echo-wasm/main.go reviewed — bounded 1024-byte buffer, no fs/socket access, safe pattern.
- Impact: Low — HTML/CSS injection only in the current gateway configuration; the unescaped-reflection pattern will be copied into plugins that assume a stricter sandbox.
- PoC: not run (static pattern); gateway path verified by reading http_gateway.go.
- Fix hint: html-escape the reflected path in the example and use an atomic KV increment if the host offers one.

### [Info] LEDGERSTORAGE-9: Socks5/tunnel — solid egress controls (no SSRF, cert-bound identity) but unbilled, rate-unlimited, and unwired into the node bundle
- Confidence: CONFIRMED
- Location: plugins/socks5/socks5.go:64-160, pkg/transport/egress/policy.go (Resolve: all resolved IPs must be Public — private/loopback/CGNAT/reserved/multicast rejected; mixed answers rejected; dials pinned numeric IP → no DNS-rebinding TOCTOU; single-label domains rejected; no search-suffix expansion), plugins/tunnel/tunnel.go:29-46 (fixed operator Targets map), pkg/transport/mux.go:160 + admission_tls.go:11-21 (stream PeerID derived from the mTLS cert, not a self-reported header)
- Attacker model: admitted peer trying to use the node as an open relay / SSRF pivot.
- Mechanism/assessment:
  - Socks5: Authorize callback mandatory; CONNECT only (no UDP ASSOCIATE → no UDP leak vector); BND.ADDR 0.0.0.0:0. Private destinations always denied (AllowPrivate deprecated) → LAN SSRF blocked. DNS: the proxy node resolves domains with its own resolver, so queried DOMAINS leak to the proxy operator's upstream DNS by design; the target sees the proxy's egress IP, not the client's; the client's Salp identity is known to the proxy operator (authorized-peer model). No byte accounting or per-connection limit beyond the mux's per-peer stream budget (takePeerSlot).
  - Tunnel: not an open relay — only preconfigured operator targets (which may be LAN addresses, by design); exact-match target names; Authorize mandatory. Same unbilled/unlimited caveat.
  - Neither plugin is referenced outside its own package (not in the node builtin bundle) — shipped but unwired.
- Evidence: repo-wide grep for socks5/tunnel references; egress.Resolve traced end-to-end.
- Impact: Low/Info — the security model is sound for what exists; the gap is accounting (see LEDGERSTORAGE-2) and integration.
- PoC: plugins/socks5/socks5_test.go and tunnel_test.go cover admit/deny paths (pre-existing, not run by me).
- Fix hint: none required; if wired, route their bytes through the quota hook.

### [Info] LEDGERSTORAGE-10: CAS — structurally sound verification; minor gaps (HasBlock stat-only, no self-heal, permanent peer eviction, nil transport in shipped build)
- Confidence: CONFIRMED
- Location: pkg/cas/store.go:73-118 (PutBlock derives the key FROM the data → wrong-data-under-valid-key is impossible; GetBlock re-hashes on every disk read; HasBlock is os.Stat only), store.go:114-118 (PutBlock trusts an existing .blk without re-verification), pkg/cas/swarm.go:196-232 (fetchSingleBlock: sha256 of every peer-served and webseed-served block checked BEFORE PutBlock; assembled root verified after streaming; webseed responses capped at MaxBlockSize+1), swarm.go:117-124 (peers with ≥2 strikes evicted; penalize never decays), pkg/node/node.go:284 (NewSwarmFetcher(casStore, nil, 8) — transport nil in the shipped build), pkg/gateway/http_gateway.go:261-301 (/_cas/ serves verified blocks; sniffed images inline, everything else attachment + nosniff)
- Attacker model: malicious swarm peer, malicious webseed, disk corruption.
- Mechanism/assessment:
  - Wrong/stale/empty blocks from a swarm peer are caught by per-block hash verification and strike-evicted; amplification is bounded per block (≤4MiB) but FetchBlockFromPeer's response size cap is delegated to the transport implementation (interface contract has no limit).
  - Gaps: HasBlock reports corrupted .blk files as present (PoC: HasBlock=true, GetBlock fails) with no self-heal; two transient network errors permanently evict an honest peer (penalize never decays); duplicate chunk hashes in one FetchSwarm are fetched concurrently by different workers (duplicate work/stats); FetchSwarm detects a root mismatch only AFTER streaming the payload to w (gateway path is safe because it passes root==chunk hash and checks err before responding).
  - Shipped-build note: node.go wires SwarmFetcher with nil transport, so the peer-swarm path is currently dead — only the HTTP webseed fallback can serve blocks.
- Evidence: TestCASCorruptionCaughtOnGetButNotHas (ran, PASS); code traces above.
- Impact: Info — integrity model holds; availability/robustness nits.
- Fix hint: re-verify (or re-fetch) on HasBlock hits; decay strikes; cap transport responses at MaxBlockSize.

## Focus-area answers

1. **地址泄露 (address leakage)** — No Critical finding in this slice. Drive `list` leaks file metadata (names/sizes/hashes/replica plans/created_at) across ALL groups to any peer (LEDGERSTORAGE-3). Ledger transfer JSON exposes FromPub/ToPub/Memo in the clear to every deliverer/relay. Socks5: target sees the proxy's IP (not the client's); client's domains leak to the proxy operator's resolver by design (LEDGERSTORAGE-9). Tunnel targets are operator-configured. Deeper overlay address/topology leakage is the transport slice's scope.

2. **身份泄露 (identity leakage)** — Drive records leak real filenames to any peer; voice frames leak SenderPub/SenderName to room members and relays — and the signature that should bind sender identity is never verified, so the leaked identity is forgeable (LEDGERSTORAGE-7). Ledger transfers expose both public keys + memo plaintext. Positive: inbound stream PeerID is cert-derived (mux.go:160 certPeerID), so socks5/tunnel Authorize cannot be header-spoofed.

3. **恶意刷贡献值 (contribution farming)** — Main findings here:
   - (a) Replay: NO nonce/TransferID dedup anywhere; ±600s skew bounds the window to 1200s, but within it the same signed transfer is re-credited indefinitely, bounded only by the sender's balance on that ledger; and per-node ledgers with no global settlement credit one signature on EVERY ledger it touches (LEDGERSTORAGE-1, PoC).
   - (b) Self-economy: A→B→A loops are net-zero on a single ledger (atomic Transfer, from==to no-op); there is NO relay-earns path in code, so "relay pays itself" doesn't exist yet; two-identity self-economy inflates only via the cross-node duplication of (a) (LEDGERSTORAGE-1).
   - (c) Semantics: negative/zero rejected on all paths; Transfer atomic with check-before-mutate (no underflow); int64 overflow can make flows free or CREDIT the balance (LEDGERSTORAGE-4); Quote rounds UP → favors the payee; fragmented small flows cost strictly more than one big flow.
   - (d) Who pays: nobody, currently — CheckQuotas has zero production callers, so neither sender pays nor relay earns; the shaper's idle accounting feeds only local metrics (/traffic endpoint), never the ledger; a malicious relay cannot over-claim because no byte-report path exists (LEDGERSTORAGE-2).
   - (e) Ack: binds TransferID/From/To/Amount + receiver-chosen ts, NOT the transfer's ts, and is never freshness-checked → old acks replay as valid forever; per-transfer cap 500000 cents exists but there is NO per-day/per-peer cap — 20 consecutive max-size transfers accepted in the PoC (LEDGERSTORAGE-1/5).

4. **插件攻击 (plugin attacks)** — Builtin plugin streams are raw byte pipes with no peer identity and no per-peer ACL (manager.go:249): drive/ledger/voice rely entirely on frame-level auth (signatures) — drive has none beyond content hashes (LEDGERSTORAGE-3), voice's is never verified (LEDGERSTORAGE-7), ledger's is sender-signature-only with replay (LEDGERSTORAGE-1). Unbounded drive memory = per-peer DoS vector. Voice protocol frame ingestion is dead in the shipped build (resolver always false). Example templates: salp-echo-wasm clean; salp-site-wasm ships unescaped path reflection + racy counter, mitigated by gateway CSP/sandbox (LEDGERSTORAGE-8). WASM/IPC distribution pipeline is the PluginAudit slice.

5. **Other** — CAS integrity model verified sound end-to-end (LEDGERSTORAGE-10); socks5/tunnel egress controls solid but unbilled and unwired (LEDGERSTORAGE-9); shaper foreground detection is dead code, so relay ratio never throttles for foreground activity (LEDGERSTORAGE-2).
