# Salp Blind Mailbox Envelope Specification (v1)

`BlindEnvelope` is the only unit stored by mailbox relays:

```
envelope_id        unique opaque ID (client-chosen or derived)
protocol_id        plugin protocol namespace the envelope belongs to
recipient_pubkey   recipient public key bytes
sender_pubkey      sender public key bytes (optional)
ciphertext         opaque encrypted payload, never interpreted by the relay
expire_at          unix seconds, 0 = no expiry
replica_peers      relay peer IDs selected for replication
```

Properties:
- The store never inspects payload type or plaintext and imposes no chat/file
  schema. Any non-empty ciphertext for any protocol namespace is accepted
  subject to capacity and expiry.
- Duplicate `envelope_id` submissions are idempotent only when protocol and
  ciphertext are identical; otherwise rejected as an ID collision.
- `PullEnvelopes(protocol, recipient_pubkey, cursor, limit)` returns envelopes
  sorted by `envelope_id`, strictly after `cursor`, skipping expired entries.
- `AckEnvelope` removes an entry after recipient acknowledgement.
- `expire_at` is enforced on put (already expired rejected) and on pull.

Replication:
- `SelectReplicas(envelope_id, peers, count)` uses rendezvous hashing with
  `SHA-256(envelope_id || 0x00 || peer_id)` to choose a deterministic set of
  target relays.
- `Replicator.Put` stores locally then pushes to selected peers; failures are
  reported per peer, never silently ignored.
