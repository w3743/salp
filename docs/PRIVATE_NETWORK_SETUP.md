# Private network setup

Use two profiles running Salp in desktop mode. On the node that will stay
reachable, open the console, choose **创建或加入私有网络** and create a named
network. The owner listens for EasyTier TCP traffic on port **11010**; the
management console remains loopback-only. Do not expose its HTTP port.

1. On the new device, open the same setup page and copy **本机设备码** to the
   owner over a trusted channel. The device code contains public keys only.
2. The owner pastes that code and checks the suggested bootstrap address.
   For a LAN, use the owner's reachable LAN IPv4 and port. For different
   networks, supply an existing reachable IPv4 TCP mapping to the owner's
   port. The setup does not configure firewalls or port forwarding.
3. Paste the returned **SALP-PRIVATE1** invitation on the new device and
   select **加入网络**. No JSON editing or restart is needed. Select **测试和
   建网设备的连接** to confirm the authenticated connection separately.

The owner signing key and network settings are sealed together. Import is
bound to the target device, encrypted to its X25519 key, and signed by the
network root. The member certificate is also bound to that device's Ed25519
key. An imported private root does not become a plugin or software-update
root. Handle invitations privately and confirm the owner before joining a
new network. The import window is 24 hours, and members have 30-day
certificates. A profile cannot silently switch networks; use a different
data directory for a separate network. Renewal and unattended re-enrollment
are not part of this setup.

This flow is for a private network with a reachable owner node, not the
public enrollment service. Existing manual profiles are unchanged.
INV3/INV4 can still be parsed with the existing dry-run API, but parsing
does not enroll the device. An agent's network scope can preview an
invitation; actual import requires the local desktop console or an admin
credential.

CI exercises two isolated profiles over EasyTier and verifies a
channel-bound, mutually authenticated probe before and after restarting the
guest. It does not replace a test on two Windows devices behind different
routers.

## Shared Salp fabric (operator-managed preview)

A profile with `shared_fabric_ipv4` starts one EasyTier transport on the
`salp-public-v1` rendezvous network, even before it joins a private network.
Members of different private networks can have overlay reachability without
being able to use one another's services. Each private profile retains its own
admission root, mutual TLS and recipient-bound invitations. An invitation
contains the owner's signed virtual endpoint, not bootstrap addresses or a
transport secret.

Assign each device a unique address in `100.64.0.0/10`. Example seed profile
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
The physical bootstrap address field is not used for these invitations. If the
fabric is not configured, standalone LAN operation is unchanged. Do not switch
an existing standalone profile by replacing configuration in place; this
preview uses one private membership per profile and does not migrate profiles.

EasyTier's internal routing can relay transit without including private group
secrets. Its current Go adapter exposes a stream dial, not payer-attributed,
next-hop-confirmed forwarding bytes. Consequently this preview does **not**
charge for that transit, count only the endpoints and call it a relay charge, or
enable any new debit rule. `pkg/relayledger` provides potential paid Salp relays
with a single-authority settlement engine: a payer reserves the maximum cost;
each relay and next hop sign cumulative received bytes per route; the authority
pays only the increase and refunds unused reserve at expiry. Direct delivery
has no relay charge. That engine must be connected to an explicit, authenticated
and metered data path before enabling live payments. No public seed deployment,
automatic address assignment, multiple memberships per profile, or distributed
settlement are included.
