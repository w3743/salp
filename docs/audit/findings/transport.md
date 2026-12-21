# Transport slice audit findings — slice: transport (mux, probes, netgrade, discovery, egress, IPv6, routing, shaper)

Commit: 4991b83. Scope: pkg/transport/*, pkg/transport/{easytier,discovery,egress,ipv6}, pkg/routing/*, specs/02_transport_routing.md.
All PoC files under `poc/transportaudit/` (module-internal; run `go test ./poc/transportaudit/ -v` from repo root). All three PoC tests were executed and PASS.

Important wiring context established by exhaustive grep (this changes severity of several findings):
`Router.CheckQuotas`, `Router.SelectRoutes`, `SetCandidates/AddCandidate`, `RecordProbe`,
`ConfigureProbe`, `IdleUploadShaper.AcquireRelayQuota/Allow`, `RecordForegroundEgress`,
`NewDefaultRateLimiter`, the whole `pkg/transport/discovery` package, and the ipv6
punch/pinhole/roaming helpers have **zero production callers** at this commit (tests only).
The node (`pkg/node/node.go`) registers hooks and reads `router.Role()` for status only.
What IS wired: mux+TLS for all overlay traffic, ServeProbeStream (node.go:388, onboarding.go:306),
onboarding PingDropPeer (onboarding.go:515), ServeDualStackBridge server (node.go:382),
join-relay/gossip/index handlers (node.go:369-378), egress policy (join_relay.go:175, plugins/socks5).

---

### [Medium] TRN-1: Quota/shaper enforcement is dormant — every relay data path moves bytes uncharged and the relay-ratio cap is never applied
- Confidence: CONFIRMED
- Location: pkg/routing/router.go:227 (CheckQuotas — the only hook invoker); pkg/routing/shaper.go:101,170,205; pkg/node/node.go:297-298; pkg/node/builtin_no_plugins.go:21-23 (and builtin_official_plugins.go:33-35); relay paths: pkg/mailbox/rpc.go:111, pkg/gateway/http_gateway.go:169+383, pkg/transport/ipv6/bridge.go:48, pkg/identity/join_relay.go:88, pkg/node/node.go:372-378
- Attacker model: any admitted peer pushing third-party traffic through an EdgeRelay terminal (mailbox put/pull, HTTP-over-Salp site, dual-stack bridge, join relay). Controls stream volume and concurrency.
- Mechanism: node.go registers `IdleUploadShaper` (node.go:298) and the ledger `QuotaHook` (builtin bundle) on the Router. The only code that calls `QuotaHook.Allow` is `Router.CheckQuotas` (router.go:227-236), which has no production callers — verified by repo-wide grep (only pkg/routing/router_test.go and plugins/ledger/ledger_test.go call it). Every mux protocol handler writes to the stream directly and never references the router/shaper/ledger; `RecordForegroundEgress` likewise has no caller, so even if CheckQuotas were wired, foreground yield could never trigger. Result: (1) the shaper ratio cap (`measuredUpBps*maxRelayRatio`, default 4 MiB/s * 0.30) is never enforced on any path; (2) the ledger balance is never debited by node traffic; (3) `ShaperSnapshot.TotalRelayedBytes` (served at /api/traffic, TUI) stays 0 forever.
- Evidence:
  - `func (r *Router) CheckQuotas(...)` — grep for `CheckQuotas(` returns only router.go, router_test.go, ledger_test.go.
  - PoC: real `ipv6.ServeDualStackBridge` handler on a real mux; 400 KiB pumped island→bridge→upstream; `shaper.Snapshot().TotalRelayedBytes == 0` and hook-call counter == 0, while control `rtr.CheckQuotas(..., 400KiB)` charges both hooks correctly.
  - Related library-level gaps (latent, same subsystem): `CheckQuotas` is fail-closed on hook error (good) but has no refund path — if a later hook rejects after an earlier one charged (registration order is shaper-then-ledger), the earlier charge is lost; `DefaultRateLimiter.Allow` creates each new peerID bucket at FULL burst and keys buckets by raw string (format variance or peerID rotation resets the cap), buckets map is unbounded, and `Refund` can refund bytes never tracked as outstanding.
- Impact: An EdgeRelay forwards unbounded third-party bytes with zero billing and zero pacing (focus area 3: contribution farming has no consumption side in the shipped node); UI/TUI shaper telemetry is vacuous.
- PoC: poc/transportaudit/poc_test.go `TestQuotaHooksDormantOnRelayPaths` — RAN, PASS.
- Fix hint: call `router.CheckQuotas` (or `shaper.AcquireRelayQuota` + ledger charge) at each mux relay egress point and record foreground egress on local sends.

### [Low] TRN-2: PING2 silently downgrades over non-TLS conns — no channel binding, no signer↔peer binding, captured exchanges replayable
- Confidence: CONFIRMED
- Location: pkg/transport/mtls.go:98-110 (probeChannel returns `nil,nil` for non-TLS), :193-199 (response key check guarded by `len(binding) > 0` and `*streamConn`), :308-314 (request key check likewise); pkg/transport/transport.go (ProbeResult carries no "bound" indicator)
- Attacker model: MITM or malicious intermediate on a plaintext probe channel; also replay attacker recording a previous exchange.
- Mechanism: `probeChannel` only computes the EXPORTER-Channel-Binding when the conn is (or wraps) a `*tls.Conn`; otherwise it returns `(nil, nil)`. `ping2SigningMessage` then signs the standalone `PING2|nonce|sign_pub|ts` format (no binding), and BOTH signer↔identity checks are skipped (`if len(binding) > 0`). Consequences: (a) a response signed by any self-consistent key is accepted even though the stream claims a different peer identity; (b) a captured (request, response) pair is replayable within the ±120 s timestamp window because nothing binds it to a session secret. The mux path always has TLS 1.3, so enforcement holds there; the downgrade only bites direct-`net.Conn` callers of `PingDropPeer`/`ServeProbeStream`. Current production callers (onboarding.go:515, mux-registered ServeProbeStream) all use TLS mux streams, so exposure is latent — but SECURITY.md states probes bind "当前 TLS 1.3 会话及对端公钥", and the plaintext path violates that contract silently (no error, no flag on ProbeResult).
- Evidence: PoC A/B — plaintext `net.Pipe` probe with stream identity matching neither key: ACCEPTED; identical structural mismatch over a real mux TLS stream: rejected with `transport: probe response key does not match authenticated peer`.
- Impact: if any future/alternative caller probes over plaintext, latency samples and signer attribution are forgeable; replays possible.
- PoC: poc/transportaudit/poc_test.go `TestPing2PlaintextDropsPeerBinding` — RAN, PASS.
- Fix hint: require a non-empty binding (fail closed) unless the caller explicitly opts into standalone mode, or surface the downgrade on ProbeResult.

### [Low] TRN-3: Netgrade safety demotions never fire in production, and the punchability seed loop is dead code
- Confidence: CONFIRMED
- Location: pkg/transport/netgrade.go:124-131 (OnACPower/IsMeteredLink/MeasuredUpBps default when nil), :179-194 (defaultIPv6SocketProbe), :158-166 (promotion gate); pkg/node/node.go:290 and :729 (production GradeOptions)
- Attacker model: n/a (self-inflicted policy gap); affects which terminals accept relay load.
- Mechanism: (1) The comment at netgrade.go:158 says "Never burden battery-powered, metered-hotspot, or low-uplink terminals with 3rd-party relay load", but both production call sites pass only `Seeds`+`AllowEdgeRelay`, so `OnACPower` defaults true, `IsMeteredLink` false, `MeasuredUpBps` 4 MiB/s — the demotion branch `!opts.OnACPower || opts.IsMeteredLink || opts.MeasuredUpBps < minEdgeRelayUploadBps` can never be true in a shipped node. (2) `defaultIPv6SocketProbe`'s loop over seeds returns `false, true` inside AND after the loop — the seed-address-family check is dead; any bindable GUA UDP socket ⇒ `punchable=true`, so EdgeRelay promotion never reflects actual punch feasibility (e.g. IPv4-only seeds).
- Evidence: code read; netgrade_test.go passes only because tests inject the options. node.go:290 `GradeOptions{Seeds: cfg.Peers, AllowEdgeRelay: cfg.AllowEdgeRelay}` — no power/metered/uplink fields.
- Impact: every GUA-capable host with `allow_edge_relay` becomes EdgeRelay-eligible regardless of battery/metered/slow-uplink reality; shaper baseline is a flat 4 MiB/s. Role is locally computed (candidate gossip dormant), so impact is over-burdened terminals, not routing compromise.
- PoC: none needed (traced); behavior differences are structural.
- Fix hint: inject platform power/metered/uplink probes at node.go:290 and make defaultIPv6SocketProbe branch on seed family (or delete the dead loop).

### [Low] TRN-4: IPv4 LAN discovery stores beacons' `0.0.0.0:<port>` verbatim — undialable peer entries
- Confidence: CONFIRMED
- Location: pkg/transport/discovery/lan_udp.go:150-153 (`addr := b.ListenAddr; if addr == "" { addr = from.String() }`), :205-215 (beacon advertises `d.conn.LocalAddr()` — "0.0.0.0:<port>" on the default bind); contrast pkg/transport/discovery/lan_dualstack.go:236-249 (resolveBeaconEndpoint substitutes the source IP for 0.0.0.0/::/empty hosts)
- Attacker model: passive (any LAN observer / default-configured node); no attacker needed — the bug triggers on the default `ListenAddr: "0.0.0.0:0"` bind.
- Mechanism: `sendBeacon` advertises the socket's LocalAddr. A node bound to 0.0.0.0 advertises "0.0.0.0:<port>". The receiver only falls back to the observed source address when `ListenAddr` is EMPTY, so "0.0.0.0:<port>" is stored as-is in `peers` and passed to `OnPeer`/`OnPeers`. Every default-bound LAN peer collapses to an undialable address (distinguished only by ephemeral port). The dual-stack v2 implementation fixed exactly this with `resolveBeaconEndpoint`; the v4 path did not.
- Evidence: PoC — beacon with `listen_addr:"0.0.0.0:51234"` stored verbatim; empty `listen_addr` correctly falls back to source `127.0.0.1:<port>`. Existing test (discovery_test.go TestLANDiscoveryFindsLocalPeer) binds 127.0.0.1 explicitly and misses the case.
- Impact: latent — the discovery package currently has no production consumers (no caller constructs LANDiscovery or registers GossipProtocolID). When wired, discovered IPv4 peers would be undialable.
- PoC: poc/transportaudit/poc_test.go `TestLANDiscoveryZeroAddressBeacon` — RAN, PASS.
- Fix hint: in listenLoop, treat unspecified hosts (0.0.0.0/::) like empty and substitute `from.String()`, as lan_dualstack.go already does.

### [Info] TRN-5: Spec drift — documented SLP1 wire format does not exist; implementation derives peer identity from the TLS cert (strictly stronger)
- Confidence: CONFIRMED
- Location: specs/02_transport_routing.md:10 (`ASCII "SLP1" | uint16be protocol_len | uint16be peer_len | protocol | peer`) vs pkg/transport/mux.go:344-356 (readProtocol: uint16be protocol_len + protocol only; no magic, no peer field), pkg/transport/admission_tls.go:11-38 (certPeerID/writeProtocol/pinPeer), pkg/transport/mux.go:146-186,255-285
- Mechanism/analysis: answering hunting item 1 directly:
  - There is NO claimed-peer string on the wire, so "peer claiming a DIFFERENT peerID than its cert" is structurally impossible at the mux layer; `stream.PeerID()` is `certPeerID` (sha256(pubkey)[:16] of the TLS leaf) on both sides (mux.go:160,277). The "SLP1" magic exists only in pkg/sealer/software.go (file sealing), not on the wire.
  - Length-field bugs: protocol_len is uint16be, rejected if 0 or >256 (mux.go:348-352); writer side capped by OpenStream's `maxProtocolLen` check (mux.go:246-248). No overlapping/overflowing fields remain (single length field).
  - Dispatch is exact-match map lookup (mux.go:174-183); unknown/unregistered protocols close. No prefix/pattern confusion.
  - Client-side pinning: `peerID@address` form pins via `VerifyConnection`+`pinPeer` (mux.go:263-271); address-only dials verify membership, not identity (documented).
  - mTLS: TLS 1.3 mandatory both sides, no plaintext fallback, ALPN `salp/2` checked both sides; client certs required (`RequireAnyClientCert`) and verified by `admissionVerifier` (pkg/identity/admission_tls.go:63-82): exactly-1-cert chain, Ed25519, AdmissionCert extension validated (root sig, network_id binding, subject-key binding, issue/expiry window, revocation of peer AND cert). The two admission_tls.go files are complementary, not divergent (transport: framing helpers; identity: cert construction + verifier). No ServerName/hostname check exists or is needed (identity is key-based); no other tls.Config in pkg/ (grep).
  - Per-authenticated-identity budget: 64 concurrent + 128-token burst rate per cert-derived peerID, isolated across identities sharing a source IP (mux.go:188-225; transport_test.go TestMuxAuthenticatedPeerQuotaIsolated). Minor: a concurrency-rejected attempt still consumes a rate token (intentional per comment).
- Impact: none directly; the spec should be updated to the implemented framing. The deviation is security-positive.
- PoC: none (traced).
- Fix hint: update specs/02 to "TLS 1.3 ALPN salp/2 | uint16be protocol_len | protocol | cert-derived identity".

### [Info] TRN-6: GossipPeers trusts self-declared PeerID, per-claimed-ID dedup, unbounded seenMsg, full peer-set replies
- Confidence: CONFIRMED (latent — package has no production consumers)
- Location: pkg/transport/discovery/gossip_peers.go:107-139
- Mechanism: `HandleConn` reads one JSON frame from a raw `net.Conn` and trusts `msg.PeerID` from the payload (no binding to any TLS identity — HandleConn doesn't even receive a transport.Stream). The 1 s anti-replay window is keyed by the CLAIMED PeerID, so rotating fake IDs bypass dedup; `seenMsg` is never pruned (unbounded growth per distinct claimed ID — memory DoS); every accepted frame triggers a reply containing the node's full peer set (up to `max`, default 256 addresses) to any partner that can reach it.
- Impact: if wired over a raw conn, peer-list leakage to untrusted partners and identity spoofing within the gossip layer itself (overlay-level mTLS still gates actual dials). When wired over the mux, `msg.PeerID` should be checked against `stream.PeerID()`.
- PoC: none (traced; discovery_test.go exercises only the happy path).
- Fix hint: verify claimed PeerID against the connection's authenticated identity; bound seenMsg (e.g. sweep with the peer set).

---

## Focus-area answers

1. **地址泄露 (address leakage):** No finding beyond documented behavior. EasyTier `Hostname` is random (`randomSecret()[:16]` from 32 crypto-random bytes, node.go:354-366) — the real OS hostname never reaches the overlay. The netgrade ConnectivityProfile (global IPv6 addrs, power, metered, measured uplink) is exposed only via the loopback local API (node.go:744-751), not on the wire. No IP/port logging in pkg/transport or pkg/routing (grep). LAN beacons carry peer_id + LAN listen address (dormant package; v4 has the TRN-4 0.0.0.0 bug). **Yes — the public fabric leaks the node's public IPv4 endpoint (IP:port) to every mesh member and to the public EasyTier relays it connects to, by design** (P2P endpoint exchange); SECURITY.md documents that Salp does not hide underlying IPs/traffic patterns/EasyTier metadata. Info-level, documented.

2. **身份泄露 (identity leakage):** PeerID and Ed25519 public key are visible to every admitted member via the AdmissionCert-bearing TLS leaf (certPeerID); PING2 additionally exposes sign_pub (the same key) and timing. The mux adds no extra identity surface — no wire-claimed identity exists (TRN-5), so a malicious admitted peer cannot learn or claim more than its own cert identity; inbound handlers all consume cert-derived `stream.PeerID()` (e.g. pkg/mailbox/rpc.go:112,172). LAN beacons and (dormant) gossip expose peerID/peer-list to LAN observers. Nothing beyond the documented "relays see connection-layer identity + timing + size buckets".

3. **恶意刷贡献值 (contribution farming):** The consumption/enforcement side is missing in the shipped node: ledger `Allow` and the shaper are only reachable via `Router.CheckQuotas`, which has zero production callers (TRN-1) — node traffic never debits balances, so there is nothing to farm against on relay paths, and equally nothing charging for service. Library-level: `CheckQuotas` is fail-closed on hook errors but lacks cross-hook refund; `DefaultRateLimiter` starts every new peerID bucket at full burst, keys buckets by raw string (format variance/rotation resets caps), has an unbounded bucket map, and `Refund` has no outstanding-charge tracking (double refunds possible) — all latent (no production callers). The credit-issuance/transfer/replay side of the ledger lives in plugins/ledger (LedgerStorageAudit slice).

4. **插件攻击 (plugin attacks, transport perspective):** The mux layer is solid: exact-match protocol dispatch, identity from cert (no mux-layer impersonation), bounded handshake fields (protocol ≤ 256 B, peer string ≤ 512 B), 8 s handshake deadline, per-cert-identity concurrency+rate budgets, ALPN checked both sides, no plaintext fallback. Notable plugin-adjacent egress surfaces: (a) the join-relay handler lets ANY admitted member make the relay node POST to any public http/https URL (join_relay.go:138-199) — bounded by egress policy (public IPs only, all resolved answers checked, dial pinned to ips[0], egress/policy.go:57-96); (b) the dual-stack bridge allowlist is operator config (`bridge_destinations`, node.go:381-386) with literal public-IPv6 validation, so remote peers cannot make the bridge dial arbitrary host:port (no SSRF beyond the allowlist); bridge io.Copy is unbounded but 1:1 and capped by mux slot budgets; (c) gateway public protocol IDs are namespace-validated (http_gateway.go:160-172).

## Verified-no-finding areas (traced, no issue)
- mTLS admission verification: expiry, network_id binding, subject-key binding, revocation (peer + cert), root signature all enforced per handshake (pkg/identity/admission_tls.go:16-33, verify.go:46-118). Minor strictness inconsistency (checkAdmission rejects `now < IssuedAt` without the 5-min skew VerifyAdmissionCert allows) — fail-safe direction, not reported.
- PING2 crypto: nonce 16 B crypto/rand, hex-validated; signPub base64url / ts decimal alphabets exclude `|` → no delimiter injection; response must echo request nonce; ±120 s window both directions; channel binding (RFC 8446 exporter) ties signatures to the TLS session on all mux paths; replay of captured exchanges fails binding/nonce.
- Route selection (library): hard filters match spec (price w/ bid fallback, update-flow bypass, load < 1.0, bandwidth, fresh-sample-required latency); sort is stable with deterministic tie-breaks (tier, has-latency, latency, price, peerID, relayID); price=0 does NOT always win — latency ranks ahead of price; fresh local samples override candidate-claimed latency; sample keying by candidate PeerID matches the test convention (PeerID = next hop). Candidates are node-local (no untrusted gossip source at this commit), so lying-relay manipulation of AdvertisedBps/LoadRatio/Price is bounded to the local candidate set.
- Egress policy: mixed public/private DNS answers rejected; single-label hosts rejected; zone IDs rejected; absolute-name lookup; numeric pinning; CGNAT/reserved/doc prefixes excluded; IPv6 limited to 2000::/3 public.
- IPv6 punch/pinhole/roaming: AEAD with per-session token, sender peerID inside ciphertext, exact-size packets, nonce-checked PCP responses, no amplification (~40 ms bursts, 2 s cap); all dormant (documented: "独立 UDP 打洞辅助函数未接入生产路径").
- EasyTier adapter: hostname random; TOML built with JSON quoting (no injection); relay URIs validated (shared_fabric.go:53-98); `AddPeers` dedup; listener/port handling sound.