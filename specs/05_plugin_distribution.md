# Salp Plugin Distribution Specification (v1)

## Plugin package
A package contains `manifest.json` (protojson `PluginManifest`) and the
artifact (`.wasm`, or an official native binary). `artifact_sha256` must match
the artifact bytes and `artifact_size` must match length when non-zero.
`salpctl plugin pack` computes the hash, generates the manifest with the local
node identity as publisher and signs it; the manifest is distributed alongside
content-addressed chunks.

## Dual index streams
- `OfficialIndexEntry`: signed by 2/3 offline roots. Carries core version and
  sequence, official plugin manifests, and the network-wide emergency lists
  `revoked_plugin_hashes` and `revoked_pubkeys`. Applying an official index
  updates the trust store revocations immediately.
- `CommunityIndexEntry`: published by any admitted user. Contains manifest,
  `chunk_hashes`, publish timestamp, publisher `AdmissionCert`, anti-replay
  nonce and `publisher_sig`. Gossiped between backbone and leaf nodes.

## Anti-abuse (`CommunityGuard`)
Before accepting a community entry the node verifies:
1. publisher `AdmissionCert` valid against a trusted root and matches the
   manifest publisher key;
2. publisher signature over canonical entry bytes and manifest signature;
3. per-publisher publishes per rolling 24 hours <= limit;
4. manifest byte size <= limit and chunk total <= limit; chunk hashes are
   64-char lowercase hex;
5. nonce not seen before for the publisher;
6. artifact hash not seen before and not on the revocation list;
7. publisher key/cert/peer not revoked.

## Revocation flow
When a publisher certificate is revoked or an artifact hash appears in the
official emergency list, online nodes stop the plugin, close its streams and
remove its index entry. `salpctl plugin revoke <plugin_id> <version>` publishes
a publisher-signed revocation record.
