# Private network setup

New private networks are created on the shared Salp fabric. Configure the
fabric on both desktop profiles as described below before creating a private
network. On the owner device, run `salp tui`, open **网络**, and select **创建私群**.

1. On the new device, copy **生成设备码** to the owner over a trusted channel.
   The device code contains public keys only.
2. The owner pastes the device code and generates a device-bound invitation.
   Keep the owner reachable on the shared fabric. Do not expose either
   device's management HTTP port.
3. Paste the **SALP-PRIVATE1** invitation and select **加入私群**. No JSON
   editing or restart is needed. Use **探测连通** to separately
   confirm authenticated connectivity.

The owner signing key and network settings are sealed together. Import is
bound to the target device, encrypted to its X25519 key, and signed by the
network root. The member certificate is also bound to that device's Ed25519
key. An imported private root does not become a plugin or software-update
root. Handle invitations privately and confirm the owner before joining a
new network. The import window is 24 hours, and members have 30-day
certificates. A profile cannot silently switch networks; use a different
data directory for a separate network. Renewal and unattended re-enrollment
are not part of this setup.

This flow is for an invite-only private network, not the public enrollment
service. Existing standalone private-network profiles must be recreated; do not overwrite their data directories.
INV3/INV4 can still be parsed with the existing dry-run API, but parsing
does not enroll the device. An agent's network scope can preview an
invitation; actual import requires the local desktop terminal or an admin
credential.

CI exercises distinct private memberships over the same EasyTier fabric and verifies a
channel-bound, mutually authenticated probe before and after restarting the
guest. It does not replace a test on two Windows devices behind different
routers.

## Across routers: use the shared Salp fabric

Before creating or joining a network on **both** desktops, open
**运维 → 更改公共网络**. Enter comma-separated URIs, up to five (`tcp://`, `udp://`, `ws://` or `wss://` with a port).
Use a common, reachable relay, preferably two or three independently
operated relays for redundancy. Salp tries direct P2P when possible; EasyTier
chooses routes, not the order of the text field. An unavailable relay does
not by itself tell you whether your authenticated private peer is reachable:
use the separate connection test after enrollment. A broken stream must
reconnect; failover does not migrate an existing TCP stream.

A public or self-hosted relay connects devices to the same EasyTier fabric.
Salp does not launch a separate EasyTier mesh for each private network on
this fabric. EasyTier encryption is enabled; private membership and service
access are separately enforced by the private admission root and mutual TLS.
No third-party relay is selected by default. Relay operators and network
observers can still see connection metadata.

Choose a different virtual IPv4 for each participating device.
This is a small-network convenience, not a globally coordinated allocation
service. The node stores relay settings sealed to the local profile and
restores them before private admission. Existing standalone LAN profiles are not converted in place.

### Headless and explicit setup

A profile with `shared_fabric_ipv4` starts one EasyTier transport on the
`salp-public-v1` rendezvous network, even before it joins a private network.
Members of different private networks can have overlay reachability without
being able to use one another's services. Each private profile retains its own
admission root, mutual TLS and recipient-bound invitations. An invitation
contains the owner's signed virtual endpoint, not bootstrap addresses or a
transport secret.

For a headless seed or explicit configuration, assign a unique address in `100.64.0.0/10`. Example seed profile
(expose TCP 11010 only on the intended network):

```json
{"shared_fabric_ipv4":"100.64.71.1","shared_fabric_listen":true}
```

Example desktop profile:

```json
{"shared_fabric_ipv4":"100.64.71.2","peers":["tcp://192.0.2.10:11010"]}
```

Replace the documentation IP above with your own reachable seed. All
participants use the same transport network. Configure seed addresses locally;
do not accept arbitrary discovery addresses from an invitation. On a configured
desktop, create a private network or import a shared-fabric invitation normally.

This preview does not charge for EasyTier transit or introduce any new debit
rule. It does not deploy a public seed, coordinate virtual addresses
globally, or support multiple private memberships per profile.

## Revoke a member device

The owner can paste a signed device code under **撤销设备**. The owner
persists a root-signed, monotonically versioned list, and rejects subsequent
mutual-TLS handshakes for that device. Guests pull and persist the latest
list from the pinned owner. A guest that cannot contact the owner can only
enforce its last verified list; existing streams are not forcibly closed.
Revocation is permanent for that key. The first version caps the list at
4,096 revoked keys and does not prune old entries.

## Verification boundaries

A real EasyTier integration test exercises isolated private admission and
reconnection through a separate seed, including a second seed and
ciphertext mailbox Put/Pull/Ack after loss of the initial seed. It runs with
direct paths disabled to isolate the relay path. This is separate from the
manual acceptance test on two Windows hosts behind different routers:
verify terminal startup, authenticated join, cross-NAT
direct or relayed connectivity, and retries for offline exchange on relay loss.
