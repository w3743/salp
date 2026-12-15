# Salp Identity and Admission Specification (v1)

## Keys and identifiers
- Node signing key: Ed25519, 32-byte public key.
- PeerID: lowercase hex of the first 16 bytes of `SHA-256(ed25519_public_key)`.
- Hybrid KEM public material: ML-KEM-768 public key (1184 bytes) plus X25519 public key (32 bytes), both base64url (unpadded) in the identity record.
- Private keys are persisted only through the platform `Sealer` (Windows DPAPI/CNG-TPM, Linux systemd-creds/Argon2id key file, macOS Keychain).

## AdmissionCert
JSON object fixed field order for canonical signing:

```
{"v":1,"network_id":"salp-global","peer_id":"<peer id>",
 "subject_pubkey":"<b64url ed25519>","kem_pubkey":"<b64url>",
 "issued_at":<unix>,"expires_at":<unix>,"issuer_pubkey":"<b64url ed25519>"}
```

`signature` is the base64url Ed25519 signature over the canonical JSON bytes
(excluding `signature`). Verification rules:
1. `v` must be 1.
2. Issuer key must equal an anchored offline root key when `rootPub` is supplied.
3. Signature must verify over canonical bytes.
4. `now` must satisfy `issued_at - 5m <= now <= expires_at`, and
   `expires_at > issued_at`.
5. `peer_id` must equal the PeerID derived from `subject_pubkey`.
6. Admission is additionally gated by the network-wide revocation lists:
   revoked peer keys, publisher keys, certificate hashes and plugin artifact hashes.

The underlying `network_secret` is only a public global segment identifier and
is never treated as an authentication boundary.

## Invite codes
- `INV3:` full invite: `base64url(JSON(InviteToken))` with network, invite ID,
  token, service URL, bootstrap peers, expiry and release anchor fields.
- `INV4:` short invite: same token without version and with global network
  trust reconstructed from the built-in fixed global network configuration.
- Expired invites (`expires_at != 0 && now > expires_at`) are rejected.

## Join relay
Protocol ID: `/salp/join/1.0`. A member relays an opaque encrypted join request
to the invite's join service. The relay validates `invite_id`, non-empty
payload, nonce, hop limit (decremented, max 4) and only forwards http/https
targets. The relay never inspects or decrypts the payload.
