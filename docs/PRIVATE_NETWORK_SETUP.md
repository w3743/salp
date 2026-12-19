# Private network setup

New private networks are created on the shared Salp fabric. Configure the
fabric on both desktop profiles as described below before creating a private
network. On the owner device, open the console, choose **创建或加入私有网络**
and create a named network.

1. On the new device, copy **本机设备码** to the owner over a trusted channel.
   The device code contains public keys only.
2. The owner pastes the device code and generates a device-bound invitation.
   Keep the owner reachable on the shared fabric. Do not expose either
   device's management HTTP port.
3. Paste the **SALP-PRIVATE1** invitation and select **加入网络**. No JSON
   editing or restart is needed. Use **测试和建网设备的连接** to separately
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
invitation; actual import requires the local desktop console or an admin
credential.

CI exercises distinct private memberships over the same EasyTier fabric and verifies a
channel-bound, mutually authenticated probe before and after restarting the
guest. It does not replace a test on two Windows devices behind different
routers.

## Windows LAN preview

Use two fresh desktop profiles on a trusted private IPv4 subnet. Keep existing
profiles in their own data directories. No separate EasyTier installation is
required. This preview needs one eligible physical interface with a single
private IPv4 address per machine.

1. On the owner, select **开启局域网监听**. Salp attempts TCP 11010 on the
   selected interface, then 11011 and 11012 only on confirmed conflicts.
   Record the displayed endpoint. A listener alone does not verify a route.
2. Select **允许附近设备发现 60 秒**. During this window the owner answers UDP
   queries on port 17913. Keep the page open. On the joining computer select
   **发现附近设备**. A scan lasts up to three seconds.
3. Compare the displayed address and port with the owner through a trusted
   channel. Selecting a candidate fills **手动配置连接地址**. Review it before
   pressing **保存并连接**. If broadcast is unavailable, enter the owner's
   displayed TCP URI manually. This still requires TCP reachability.
4. Complete the device-code and invitation exchange above. Discovery results
   are unauthenticated. Never rely on a listed address to identify the owner.

The desktop saves the owner's listener preference and reselects the address
on restart. If selection is ambiguous or the network is public, restore one
eligible private connection and restart. A confirmed guest address is saved
as a bootstrap URI. Automatic guest recovery after a change of owner address
or port has not been verified. The preview does not change firewall rules.

### Test boundaries

Windows AMD64 and ARM64 each passed interface selection and a local TCP dial
on the fallback port with TCP 11010 already in use. Cross-host TCP initially timed out. With temporary private-profile
inbound rules limited to the test executable and ARM64 peer on the AMD64
owner, UDP discovery on 17913 found the expected endpoint and the overlay
exchanged ping/pong on the fallback listener. A separate run verified
device-bound invitation import, mutual TLS and a signed private probe.
The test firewall rules were removed afterward.

These are two-host test results with disposable in-memory identities.
The guest ran under SSH, where Windows denied DPAPI protection. Do not disable identity protection.

A separate AMD64 run of TestWindowsLANOwnerRestartLive verified owner DPAPI recovery in two
subprocesses: closing and reopening the node, then checking the
original identity, network root and virtual address. A revoked guest
was denied; a fresh device was accepted. Set
SALP_TEST_WINDOWS_OWNER_RESTART=1 to repeat with a temporary profile
on a trusted private LAN. A separate two-host Windows AMD64 and ARM64
test with disposable identities verified two encrypted DMs from the
same authenticated sender across two mTLS streams, with a duplicate
rejected between them. It used test-only key setup and the same
in-memory IM session. ARM64 interactive persistence, two-host process
restart, automatic recovery after network loss and the chat UI remain
unverified.

In a two-host pairing run over the shared fabric, after the IM session resumed the AMD64 owner revoked the ARM64 guest locally via the signed revocation list. The guest's subsequent fresh signed probe failed with `remote error: tls: bad certificate`, as expected. This does not test propagation of the revocation list to other members, nor does it verify that established streams are forcibly closed.

To reproduce with Windows node test binaries, run only TestLANTransportPair
with verbose output and a bounded timeout. Set SALP_LAN_PROBE to listen on
the owner and to the expected LAN IPv4:port on the guest. Enable
SALP_TEST_DISCOVERY=1 on both to require the discovered address to match.
With SALP_TEST_PAIRING=1 on both, use a trusted harness to forward the value
after DEVICE from guest stdout to owner stdin, then the value after INVITE
back to guest stdin. Never retain these lines in logs. Check both exit codes.

## Across routers: use the shared Salp fabric

Before creating or joining a network on **both** desktops, expand
**跨网：配置公共或自建中继** on the private network page. Enter one URI per
line, up to five (`tcp://`, `udp://`, `ws://` or `wss://` with a port).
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

The desktop proposes a virtual IPv4 derived from the device identity.
Operators can override it before enrollment if the proposed address conflicts.
This is a small-network convenience, not a globally coordinated allocation
service. The console stores relay settings sealed to the local profile and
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
verify tray double click, context menu, startup registration, cross-NAT
direct or relayed connectivity, and retries for offline exchange on relay loss.
