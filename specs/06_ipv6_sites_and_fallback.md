# 06. IPv6 Terminal Offloading, WASM Websites & Out-of-Band Fallback Recovery

## 1. Three-Tier Dynamic Node Promotion (`pkg/transport/netgrade.go`, `pkg/routing/`)

1. Every Salp node evaluates its live network connectivity and host environment into one of three roles:
   - `leaf`: Metered link, battery power, or unpunchable CGNAT/symmetric NAT; consumes services only.
   - `edge_relay`: Unmetered link, AC power, and reachable/punchable Global Unicast IPv6 (`2000::/3`, excluding Teredo/6to4/ULA); automatically offloads relay streams, dual-stack IPv4-island bridging (`/salp/core/dualstack-bridge/1.0`), CAS block seeding, and blind mailbox replicas.
   - `core_seed`: Headless public server reserved for lightweight bootstrap signaling, index anchoring, and last-resort double-symmetric NAT fallback.
2. `IdleUploadShaper` (`pkg/routing/shaper.go`) caps third-party upload on `edge_relay` terminals to a configurable fraction (default `30%`) when idle, dropping immediately to a `16 KiB/s` keepalive floor whenever foreground local egress exceeds `12%` of measured uplink.

## 2. Decentralized WASM Websites & Subdomain Origin Isolation (`pkg/gateway/`)

1. Community WASM plugins run inside `wazero` with zero host filesystem or raw socket mounts, using `salp_http_register_site`, `salp_http_respond`, `salp_kv_*`, and `salp_cas_*` Host Functions.
2. The loopback gateway isolates each installed plugin site under `http://<plugin_id>.salp.localhost` and remote HTTP-over-Salp websites under `http://<site>--<publisher_pubkey_prefix>.salp.localhost` (tunneled over `/pub/<publisher_pubkey_prefix>/<site>/1.0`), stripping host admin credentials and injecting an unforgeable `X-Salp-Trust-Tier` (`OFFICIAL` vs `UNOFFICIAL`) header and top trust banner.
3. Static website assets under `/_cas/<sha256>` are fetched concurrently across multiple IPv6 `edge_relay` terminals via `pkg/cas.SwarmFetcher`.

## 3. Out-of-Band Free Public Hosting Fallback (`pkg/updater/fallback.go`)

1. Public static mirrors (GitHub Pages/Releases, Cloudflare Pages/R2 WebSeeds, GitLab Pages, plus optional threshold root-signed DoH DNS TXT hints `SALP-DOH-HINT-V2:`) are treated as **untrusted byte transports**.
2. `FallbackClient.CheckAndRecover` makes **zero external HTTP requests** while P2P connectivity is healthy.
3. When P2P is isolated or `--fallback` is requested, the client shuffles mirror URLs, verifies at least a `2/3` threshold of pinned offline root Ed25519 signatures over `SALP-FALLBACK-V1:`, enforces strict monotonic anti-downgrade (`sequence >= local_sequence`), and either hot-recovers signed `bootstrap_peers` or reassembles chunk-verified binaries from free WebSeeds for A/B slot activation.

### Gateway site boundary

- A site has a unique lower-case DNS label; `console` and labels containing
  `--` are reserved. A public route must be
  `/pub/<16-lowercase-hex-publisher-prefix>/<site>/1.0`. Registration fails
  if transport registration fails, leaving no local mount behind.
- Only loopback hosts and `console.salp.localhost` reach the console. CAS
  resources are available only under site origins; recognized raster images
  may render inline. Other CAS blocks are downloaded as data.
- Community HTML is rendered in a script-free, opaque-origin sandboxed
  iframe. The source label belongs to the gateway document, not the site.
  This does not supply anonymous routing, and is not a substitute for
  testing privacy behavior with real browsers.
