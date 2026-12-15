# Salp Transport and Routing Specification (v1)

## Overlay abstraction
`OverlayBackend` exposes `Start`, `Dial`, `Listen`, `AddPeers` and `Close`.
The default implementation wraps `easytier-go`; the dependency is isolated to
`pkg/transport/easytier` so LGPL-3.0 boundaries stay contained.

## Stream multiplexing
Every overlay TCP connection begins with a handshake:
`ASCII "SLP1" | uint16be protocol_len | uint16be peer_len | protocol | peer`.
The receiving side dispatches only to a handler registered for the exact
protocol ID. Unknown or unregistered protocols are closed.

## mTLS
TLS 1.3 is mandatory. Peer certificates embed the signed `AdmissionCert` as an
extension; verification happens in `VerifyPeerCertificate` (custom verifier),
with client certificates required on the server side.

## Signed latency probe (`PING2`)
The probe nonce is random 16 bytes. Request signature covers
`PING2|nonce|sign_pub|ts`. Responses include `probe_nonce`, `probe_ts`,
`sign_pub` and signature, accepted only when:
- nonce matches, timestamp is within a 120 second window,
- signer key matches the locally resolved peer key,
- Ed25519 signature verifies.
Only locally measured, fresh (<= 5 minutes) samples may satisfy route latency
constraints.

## Routing
Candidate set contains both direct (`is_direct=true`) and relay candidates.
Hard filters:
1. price <= `max_price_per_mb` (fallback `max_bid_per_mb`); `update` flow
   bypasses the price filter.
2. load ratio < 1.0 (and <= `max_load_ratio` if set).
3. advertised upload (`AdvertisedBps` bytes/s) >= `min_bandwidth_kbps`.
4. if `max_latency_ms` is set, a fresh local probe must exist and be <= limit.
Remaining candidates sort stably by measured latency asc, price asc, peer ID
asc, relay ID asc. Failure order for delivery: 402, 503, timeout, then next
candidate; no silent fallback outside policy.

## Node roles
`leaf` defaults to at most 8 neighbours and 0.5 forward load; `relay` defaults
to 64 neighbours and 0.9 forward load. `QuotaHook` implementations (for
example the ledger plugin) and `DefaultRateLimiter` enforce byte quotas.
