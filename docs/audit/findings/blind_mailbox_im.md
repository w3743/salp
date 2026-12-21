# Slice: blind mailbox store/replication/RPC + IM plugin crypto

Slice name: `blind_mailbox_im` (finding prefix `MBXIM`).
Audited commit: 4991b83 (repo read-only except `poc/blind_mailbox_im/`).
PoCs: `poc/blind_mailbox_im/` — 8 tests, all PASS (`go test ./poc/blind_mailbox_im/`).
Repo tests also run green: `go test ./pkg/mailbox/... ./plugins/im/...`.

## Architecture notes that frame the findings

- Two distinct mailbox implementations exist:
  - `pkg/mailbox.Store` (BlindEnvelope) — the *plugin-facing* blind mailbox.
    Exposed to plugins via `LocalCoreHost.MailboxPut/MailboxPull` (no RPC
    registration, no Replicator wiring, no Ack host function, no
    `DeleteExpired` caller in production). Effectively a local store today.
  - `pkg/mailbox.SlotStore` + `/salp/core/mailbox/1.0` RPC (`rpc.go`) — the
    *network-exposed* relay store used by offline IM (`plugins/im/offline.go`
    via `pkg/node/offline.go`, `offline_im.go`). Fixed-size buckets
    (4096/16384), token-gated ack, day-granular slots.
- `Replicator` (rendezvous hashing) and `plugins/im/noise.go`,
  `plugins/im/mls.go` (MLS) are **not wired into production paths**
  (callers only in tests). Production IM crypto = Double Ratchet
  (`service.go`) + sealed-offline hybrid KEM box (`sealed_offline.go`) +
  symmetric group epoch keys (`group_crypto.go`).
- The IM service is bridged mux→plugin over `net.Pipe`
  (`pluginhost/runtime_builtin.go`), so `StreamFrame.From` is a self-declared
  JSON field; the transport-authenticated peer ID never reaches the plugin.
- TUI uses only the offline-mailbox path for DMs (`/api/im/offline/send|sync`);
  online mux DM/group streams exist but have no production sender.

---

### [High] MBXIM-1: Group chat has no per-sender authentication — epoch key is a bearer token, sender is a forgeable claim
- Confidence: CONFIRMED
- Location: plugins/im/group_crypto.go:14-50 (SealGroupPayload/OpenGroupPayload, AAD = `GRPMSG3:<groupID>:<epoch>` only); plugins/im/service.go:520-545 (OpenGroupMessage: no `Members` check, records `Sender` as claimed); plugins/im/service.go:656-668 (handleFrame "group_msg": `frame.From` free claim); plugins/im/mls.go:442-470 (MLS Seal/OpenApplication *do* bind sender via AAD `MLSAPP1:<group>:<epoch>:<sender>` and check membership — but MLS is dead code: only `noise_mls_test.go` calls it; `GroupState.MLS` is never read outside tests).
- Attacker model: any group member (or anyone holding the epoch key, incl. a
  former member — there is no removal path, see MBXIM-9) posting on
  `/salp/official/group/1.0`; the frame-level `From` is not bound to the
  overlay peer ID because the pipe bridge drops it.
- Mechanism: group ciphertext = AES-GCM under the shared epoch key with AAD
  binding only groupID+epoch. Nothing cryptographically ties a message to a
  sender: `SealGroupMessage(groupID, sender, text)` takes `sender` as a free
  string; `OpenGroupMessage` never checks `sender ∈ g.Members`; the recorded
  `GroupMessage.Sender` is whatever the frame claimed. Any key-holder can post
  as "owner", as any member, or as a non-member.
- Evidence: `OpenGroupPayload` AAD `GRPMSG3:%s:%d` (group_crypto.go:38);
  `OpenGroupMessage` body appends `{Sender: sender}` with no membership test
  (service.go:520-545); PoC `TestGroupEpochKeyHijackByNonOwner` posts a frame
  with `From:"owner-spoofed"` and opens a message from `"not-a-member"`.
- Impact: group chat integrity is "knows the epoch key" — sender identity,
  the core of an IM trust model, is spoofable; the spec-sheet promise of
  "MLS/signed-invite authorization" is only half true (invites signed, MLS
  unwired). Also: no removal path exists at all (`Members` is add-only), so
  "removed member keeps sending" is unanswerable in production — removal
  never happens; and the epoch key never rotates except via a new invite.
- PoC: poc/blind_mailbox_im/group_offline_test.go
  (`TestGroupEpochKeyHijackByNonOwner`) — ran, PASS.
- Fix hint: bind sender into group AAD and verify per-sender signatures (or
  wire the existing MLS `SealApplication`/`OpenApplication` path), and check
  `Members` on open.

### [Medium] MBXIM-2: Group epoch-key hijack — existing-group invites accept ANY signer; EpochKey/Name not signature-covered
- Confidence: CONFIRMED
- Location: plugins/im/service.go:640-690 (acceptGroupInvite: signature digest covers only `GRPINV:<GroupID>:<Epoch>:<Seq>:<EventID>:<TargetPub>`; existing-group branch checks only `Seq > g.Seq` + unseen EventID — never that the signing key is the group's owner, never cross-checks `inv.OwnerPub` against `g.OwnerID`; `EpochKey` and `Name` are outside the signed digest).
- Attacker model: any peer that can open a group stream to the victim and
  knows the GroupID (members always know it; an out-of-group peer learns it
  out-of-band or by being told it). E2E TLS means an on-path relay cannot
  tamper, but a malicious *member* or a re-issuing *forwarding member* can.
- Mechanism: (1) victim accepts owner invite (Seq=n, key K0). (2) Attacker
  sends invite with Seq=n+1, `OwnerPub`=attacker key, `EpochKey`=K_att,
  signed under the attacker's own key — the existing-group branch accepts it
  (no owner check) and replaces `g.EpochKey`. (3) Attacker now seals/opens
  everything under K_att; the real owner's subsequent messages (under K0)
  fail GCM open on the victim's node. (4) Independently, because EpochKey is
  not in the signed digest, any member *forwarding* an invite can silently
  swap the key and the new member cannot detect it.
- Evidence: PoC — owner invite (Seq=2, K0) accepted; attacker invite (Seq=3,
  own key, K_att) accepted; attacker-sealed message opens; owner-sealed
  message then fails. Ran, PASS.
- Impact: a malicious/compromised member hijacks the room's key and reads
  (and forges) all future traffic; forwarding members can swap keys
  undetectably; `Name` is also unauthenticated.
- PoC: poc/blind_mailbox_im/group_offline_test.go — ran, PASS.
- Fix hint: pin the owner key in group state and reject invites not signed by
  it; include EpochKey+Name in the signed digest.

### [Medium] MBXIM-3: Blind Store expired envelopes are never GC'd — permanent per-recipient and total quota leak
- Confidence: CONFIRMED
- Location: pkg/mailbox/store.go:216-234 (DeleteExpired), :100-131
  (index/remove accounting), :161-196 (PullEnvelopes skips but never removes
  expired); callers: NONE in production (`grep -rn DeleteExpired` → only the
  definition; the only ack path `AckEnvelope` is called only from
  `mailbox_test.go` — there is no ack host function in
  `pluginhost/corehost.go` nor an Ack RPC in `proto/salp/v1/host.proto`).
- Attacker model: any local plugin (or future remote writer) depositing
  envelopes with `expire_at`; also a single spamming sender (see MBXIM-5).
- Mechanism: expired envelopes are skipped on pull but keep counting in
  `counts[recipient]` and `len(envs)` forever; quota checks
  (`maxPerRecipient=1024`, `maxTotal=100000`) therefore fill with dead
  entries and legitimate puts start failing with "recipient capacity
  reached"/"store capacity reached". The only remedy, `DeleteExpired`, has
  no production caller; the only removal paths (ack, id-replace) are never
  exercised for these envelopes.
- Evidence: PoC `TestExpiredEnvelopesLeakQuotaForever` — 1024 short-lived
  envelopes expire; pull returns 0; a fresh put fails with capacity;
  `DeleteExpired` reclaims exactly 1024 and the put then succeeds. Ran, PASS.
- Impact: slow unbounded resource leak → delivery failures for honest
  senders on long-running nodes; aggravated by MBXIM-5 (no sender limits).
- PoC: poc/blind_mailbox_im/blind_store_test.go — ran, PASS.
- Fix hint: call DeleteExpired on a node timer (or evict expired lazily in
  Put/Pull like SlotStore does) and add an ack/consume path.

### [Medium] MBXIM-4: Blind Store idempotency compares only (protocol, ciphertext) — silent drop for a second recipient, expiry frozen, first-putter-wins ID collisions
- Confidence: CONFIRMED
- Location: pkg/mailbox/store.go:133-160 (PutEnvelope: existing-ID branch
  returns nil iff `Ciphertext` and `ProtocolID` match — `RecipientPubKey`,
  `SenderPubKey`, `ExpireAt` are NOT compared; differing ciphertext →
  "envelope id collision" rejection); pkg/mailbox/store.go:250-258
  (IDForCiphertext binds recipient+ciphertext but not protocol/expiry).
- Attacker model: any writer choosing EnvelopeIDs (plugin-chosen; the
  helper `IDForCiphertext` is safe, sequential/low-entropy schemes are not);
  a replica or observer that has seen an envelope (ID+ciphertext) can replay.
- Mechanism: (a) put with known ID + same ciphertext/protocol but different
  recipient → returns success, stores nothing for that recipient → silent
  message loss for the second recipient. (b) Same-ID put with a new
  `expire_at` → success, expiry NOT updated (plugins extending TTL are
  silently ignored). (c) First-putter-wins: an attacker who pre-registers a
  predictable ID with their own ciphertext makes the honest sender's later
  put fail with "envelope id collision" — an ID-space denial-of-service.
- Evidence: PoC `TestIdempotentPutIgnoresRecipientAndExpiry` — dup put to
  "bob" returns nil, bob's inbox empty, alice's expiry unextended. Ran, PASS.
  Collision-rejection path traced at store.go:143-146.
- Impact: silent data loss and frozen TTLs for ID-colliding clients; spec's
  "idempotent only when protocol and ciphertext are identical" is
  implemented, but the *uncompared* recipient field makes idempotent-success
  misleading across recipients.
- PoC: poc/blind_mailbox_im/blind_store_test.go — ran, PASS.
- Fix hint: compare (or store-partition by) recipient too; reject or update
  explicitly when non-ciphertext fields differ.

### [Medium] MBXIM-5: Slot RPC has no authorization beyond slot-ID knowledge; injected garbage is unackable and occupies capacity; no per-sender accounting anywhere
- Confidence: CONFIRMED
- Location: pkg/mailbox/rpc.go:106-150 (RegisterSlotRPC: handler gated only
  by `stream.PeerID() != ""` + protocol match — no per-slot auth, no
  sender/recipient binding on put, no recipient filter on pull);
  pkg/mailbox/slots.go:120-175 (Put: format-only validation; 128/slot,
  8192 total; expired eviction only within the target slot or at global
  overflow), :176-208 (Pull: no recipient filter — slot itself is the only
  scoping), :209-228 (Ack: token-gated — a malicious RELAY cannot ack
  early because the token is sealed inside the ciphertext, good);
  pkg/mailbox/store.go:133-160 (blind store: likewise no per-sender limit).
- Attacker model: any admitted overlay peer (AdmissionCert) that opens
  `/salp/core/mailbox/1.0`; a malicious relay; a malicious contact/sender.
- Mechanism: (1) Anyone knowing a slot ID (the two contacts, the relay, or
  anyone who guesses the mailbox seed — MBXIM-8) can Put well-formed
  envelopes into any slot and Pull any slot's full contents (ciphertext +
  ack-token hashes + counts). (2) Garbage envelopes can never be acked by
  anyone but their token-holder, so stuffed slots keep their 128-entry
  budget until coarse expiry (≤7 days) and force the recipient's sync to
  re-decrypt them repeatedly (cursor resets whenever a partial page
  returns). (3) A sender can fill a victim's slot/quota outright: no
  per-sender rate limit exists in either store; the blind store's
  per-recipient quota (1024) and total (100000) are consumable by one
  identity (PoC `TestSingleSenderFillsVictimQuota`). (4) Blind store has no
  ciphertext size cap (slot store is fixed-bucket, safe).
- Evidence: PoC `TestSlotStoreStrangerCanPutAndPull` — stranger puts 127
  envelopes into the victim's slot, pulls all 128 (incl. the recipient's),
  fails to ack the real one (wrong token), acks its own garbage, capacity
  enforced at 128. Ran, PASS. Partial-failure tolerance ("≥1 replica OK =
  delivered", offline.go:203-217) mitigates per-replica stuffing but not
  systematic stuffing by all configured replicas.
- Impact: capacity DoS + wasted CPU (re-decoding garbage: ML-KEM decap +
  AEAD + Ed25519 verify per envelope per sync cycle); recipient-quota
  exhaustion by a single spammer; pull enumeration of slot contents by
  anyone with the seed.
- PoC: poc/blind_mailbox_im/slot_store_test.go, blind_store_test.go — ran, PASS.
- Fix hint: bind put/ack to an authenticated sender or slot-owner claim; add
  per-sender rate limits; cap ciphertext size in the blind store.

### [Low] MBXIM-6: Ratchet garbage desync — DH ratchet step executes BEFORE the skip-limit check, so one garbage frame permanently desynchronizes an online session
- Confidence: CONFIRMED
- Location: plugins/im/service.go:349-417 (DecryptDM: when `env.Hdr.DHSender`
  differs from `sess.DHr`, the full ratchet step runs first — rotating RK,
  CKr, CKs, DHs, DHr — and only afterwards does `skipDMKeysLocked(env.Hdr.N)`
  enforce `MaxRatchetSkippedKeys=64` and fail); service.go:419-437
  (skipDMKeysLocked).
- Attacker model: the remote peer of an ONLINE ratchet session (holds the
  shared secret). The offline path is immune: every sealed message re-inits
  a fresh session (offline.go:170-181, :269-276 — verified:
  `NewService(nil)` + `InitRatchetInitiator/Responder` per message, sessions
  zeroed via `defer tmp.sessions[id].Zero()`, no key reuse across contacts).
- Mechanism: attacker sends a frame with a fresh DHSender and N>64: receiver
  ratchets (state advances), then rejects the message (skip limit). The
  receiver's chain lineage is now keyed to the attacker's DH, while the
  honest sender continues under its original lineage → all subsequent
  legitimate messages fail GCM open until the session is re-initialized.
  (Same-DHSender garbage with large N is safely rejected BEFORE any state
  change — service.go:373-378 path.)
- Evidence: PoC `TestRatchetGarbageDesynchronizesSession` — msg0 decrypts;
  garbage (new DH, N=1000) rejected; next honest message fails
  "cipher: message authentication failed". Ran, PASS.
  Also verified correct: out-of-order delivery via skipped keys
  (`TestRatchetSkippedKeysOutOfOrder` — 0,2,1 all decrypt); header AAD binds
  V/DHSender/PN/N/InitKEM/InitDH (ratchet.go:56-70); key zeroization
  (RatchetSession.Zero clears RK/CKs/CKr/skipped); restart behavior matches
  SECURITY.md (offline re-init per message, no cross-message ratchet).
- Impact: online-session DoS (one frame kills the session); offline IM
  unaffected.
- PoC: poc/blind_mailbox_im/ratchet_test.go — ran, PASS.
- Fix hint: check the skip budget before performing the ratchet step, or
  roll state back on failure.

### [Low] MBXIM-7: Unbounded remote-triggered IM state + error-string oracle
- Confidence: CONFIRMED
- Location: plugins/im/service.go:150-158 (groups map: no cap), :640-690
  (acceptGroupInvite new-group branch creates state unconditionally;
  SeenIDs grows per accepted invite, Seq monotonic → unbounded per group),
  :648-680 (handleFrame returns raw `err.Error()` to the stream peer:
  "im: unknown group %q", "im: no ratchet session for %s", "im: epoch
  mismatch got %d want %d", "im: group %q already exists").
- Attacker model: any admitted overlay peer dialing
  `/salp/official/group/1.0` or `/salp/official/im/1.0` (pipe bridge drops
  the peer ID, so no per-peer accounting either).
- Mechanism: (1) any peer can create unlimited group entries on the victim
  via signed-looking invites (signature only proves the signer, not
  ownership relevance) and grow `SeenIDs` forever with unique EventIDs;
  frame size capped at 2 MiB and 4 MiB per connection, but the *state*
  they induce is not capped. (2) Error strings reveal whether a group
  exists, whether a ratchet session exists for a claimed peer, and the
  victim's current epoch — a state oracle for probing.
- Evidence: traced service.go paths; no cap on `s.groups` anywhere
  (CreateGroup/acceptGroupInvite/EnsurePublicGroup are the only writers).
- Impact: slow memory growth + membership/epoch probing by any admitted node.
- PoC: none needed (trace); group-creation path exercised inside
  group_offline_test.go.
- Fix hint: cap groups/SeenIDs per node and per peer; genericize error codes.

### [Low] MBXIM-8: mailbox_seed entropy is entirely user-supplied — no generator in the repo; slot (the only addressing secret) is guessable under weak seeds
- Confidence: CONFIRMED (entropy weakness is SUSPECTED-conditional on user input)
- Location: plugins/im/offline.go:29-32 (OfflinePeer.MailboxSeed from JSON
  contact file), :82-95 (ConfigureOffline validates only len==32 + uniqueness
  + key validity — all-zero or passphrase-derived seeds accepted);
  offline.go:148-152 (DeriveBlindedMailboxSlot = HMAC-SHA256(seed,
  "salp-offline-slot-v1:<recipient-pub>:<day>")); pkg/node/offline_im.go:60-77
  (contact file read, ≤1 MiB); SECURITY.md:44-45 (user supplies seed;
  `GET /api/im/offline/contact` exports PUBLIC KEYS ONLY — the seed never
  travels over the wire, good).
- Attacker model: offline dictionary attacker who observes slot IDs (sender,
  recipient, or an admitted relay peer) and can then compute/pull/stuff the
  slot; also the contact-file reader (file permissions are the user's job).
- Mechanism: slot secrecy rests 100% on the seed (recipient pubkey is public
  identity, day is guessable). With a low-entropy seed, an attacker recovers
  the seed offline, computes any (recipient, day) slot, and via the relay RPC
  pulls/stuffs it — gaining metadata (counts, timing, size buckets, ack
  progress); ciphertext stays blind (ML-KEM-768+X25519 sealed box, sender
  Ed25519-authenticated inside — verified in
  TestSealedOfflineCrossSlotReplayRejected: cross-recipient, cross-day,
  cross-envelope-ID replay all rejected via AAD binding).
- Evidence: no code in the repo generates a seed (grep: MailboxSeed only read
  in ConfigureOffline/DepositOffline/SyncOfflineInbox); PoC confirms AAD
  bindings. Ran, PASS.
- Impact: with weak seeds, third parties gain slot-level visibility and
  stuffing rights; with proper 32 random bytes, 256-bit — fine.
- Fix hint: ship a seed generator (crypto/rand) + validate seed ≠ trivial
  patterns; document entropy requirement prominently.

### [Low] MBXIM-9: Invite Seq collision with creation state; invite target never added to Members (membership is add-only, no removal path)
- Confidence: CONFIRMED
- Location: plugins/im/service.go:487-500 (CreateGroup: Seq=1), :672-682
  (existing-group branch: `inv.Seq <= g.Seq` → "replayed group invite";
  TargetPub never inserted into g.Members); grep: no `delete(g.Members...)`
  anywhere.
- Attacker model: n/a — correctness bug affecting honest flows.
- Mechanism: (1) a locally created group starts at Seq=1, so the owner's
  first invite (Seq=1) is rejected as "replayed" — discovered when the PoC
  initially failed on exactly this; invites must skip Seq=1 for locally
  created groups. (2) For existing groups, acceptGroupInvite updates
  Epoch/Seq/EpochKey but never adds TargetPub to Members — the invited member
  is invisible in membership state (and membership is decorative anyway, see
  MBXIM-1). (3) There is no member-removal API at all: Members is
  add-only; epoch keys rotate only when someone sends a new invite.
- Evidence: PoC `TestGroupInviteDoesNotAddTargetToMembers` (carol absent from
  bootstrap state — logged CONFIRMED) and the initial PoC failure at Seq=1.
  Ran, PASS.
- Impact: onboarding friction (first invite rejected), membership UI/state
  drift, stale keys after "removal" (which never happens).
- Fix hint: start invite Seq above creation Seq (or track invite Seq
  separately); add TargetPub to Members; add a removal+rotation path.

### [Low] MBXIM-10: Offline sync is fully sequential under a 25 s cap — one slow/malicious relay starves later contacts; fresh mux stream per pull
- Confidence: CONFIRMED
- Location: plugins/im/offline.go:296-364 (SyncOfflineInbox: `for range
  jobs` runs up to contacts(≤128) × days(2) × replicas(≤3) = 768 sequential
  `store.Pull` RPCs, each a fresh `mux.OpenStream` with 8 s timeout,
  `pkg/mailbox/rpc.go:157-190`); pkg/node/offline.go:29-49 (25 s ctx per
  sync cycle, 60 s period); round-robin `o.next` only reorders, it does not
  parallelize.
- Attacker model: a configured replica relay that delays responses (without
  timing out).
- Mechanism: each sync processes jobs in order until the 25 s ctx expires;
  a slow relay burns the budget before later contacts are reached. The
  cursor-retention rule (`len(rows) >= 16` keeps cursor, partial page resets
  it) means starved contacts re-scan from the beginning each cycle.
- Impact: delayed/offline-starved message delivery with many contacts + one
  slow relay; connection churn (one TLS/mux stream per pull).
- PoC: none (trace); bounded by design (25 s cap) — hence Low.
- Fix hint: parallelize pulls with a worker pool; reuse streams.

### [Info] MBXIM-11: Legacy RelayQueue + DeriveMailboxID are dead code; deterministic mailbox IDs are enumerable under a public drop secret
- Confidence: CONFIRMED
- Location: pkg/mailbox/relay_queue.go:37-198 (bounded in-memory queue,
  per-sender quota — the ONLY per-sender accounting in the repo);
  :68-73 (DeriveMailboxID = HMAC-SHA256(dropSecret, "mbx-v1:"+identityKey)).
  Grep: no production callers.
- Mechanism/Impact: if revived with a public/low-entropy drop secret, mailbox
  IDs are enumerable (HMAC is deterministic) and `Pull(mailboxID)` hands all
  frames to whoever knows the ID — no auth in the struct. Its per-sender
  quota (MaxFramesPerSender) is the model MBXIM-5 says the live stores lack.
- Fix hint: delete, or wire its sender-quota model into SlotStore.

### [Info] MBXIM-12: Noise XX/IK implementation is correct per spec but unwired; XX static keys are unauthenticated without prologue binding
- Confidence: CONFIRMED
- Location: plugins/im/noise.go (full file); callers: only
  noise_mls_test.go. `s.noise map[string]*NoiseSession` in service.go:145 is
  initialized but never read/written.
- Verification: traced both patterns end-to-end — XX (-> e; <- e,ee,s,es;
  -> s,se) and IK (-> e,es,s,ss; <- e,ee,se) DH pairings correct (ee, es/se,
  ss all match Noise spec argument order); split() directions correct
  (initiator c1/c2, responder c2/c1); 64-bit-counter 12-byte nonces;
  handshake hash stored; prologue mixed first (binds AdmissionCert per
  comment); IK initiator requires remote static; low-order X25519 points
  rejected by crypto/ecdh. No key reuse/malleability beyond standard Noise
  (XX gives no static-key authentication — the prologue/identity binding is
  what makes it safe; IK fixes it).
- Impact: none today (dead code); if wired, use IK or always bind identity
  into the prologue.

### [Info] MBXIM-13: Clock-skew window between sender's deposit day and recipient's {today-1, today} slot scan
- Confidence: CONFIRMED
- Location: plugins/im/offline.go:188-190 (sender: `day := now/offlineDay`,
  slot for that day, CoarseExpireAt=(day+2)*86400), :314-320 (recipient
  scans today-1..today); openAndRecord anti-future-dating
  (`in.SentAt > now+5min` rejected, :255).
- Mechanism: a recipient whose clock lags the sender's by ≥1 day does not
  scan the sender's current-day slot until local midnight catches up
  (delivery delay, not loss — expiry aligns exactly with the last scanned
  day, verified: no lost-message window). A sender >5 min "future" relative
  to the recipient is rejected.
- Impact: minor delivery-delay variance under skew; NTP-dependent.

---

## Focus-area answers

1. **地址泄露 (address leakage)** — Partial finding (documented-plus). The
   relay on `/salp/core/mailbox/1.0` learns: connection-layer peer IDs on
   every stream (mux header carries protocol ID + both peer IDs), the slot ID
   (blind without the seed), put/pull/ack timing, ciphertext size bucket
   (4096/16384), per-slot envelope counts, and — beyond SECURITY.md's text —
   **ack timing = read receipts** and cursor progression (MBXIM-5/MBXIM-7).
   The blind-envelope design's `replica_peers` list reveals which relays hold
   a copy (topology), but the blind store is local-only today, so it leaks
   nothing remotely yet. Public-group gossip (ports 8810/17913) exposes
   peer_id + fabric IPv4 + account_id + device cert to any gossip neighbor —
   flagged for IdentityAudit/TransportAudit. No new address leak found inside
   the mailbox stores themselves.

2. **身份泄露 (identity leakage)** — Findings MBXIM-1, MBXIM-2, MBXIM-7.
   Offline IM does well: sender pubkey lives INSIDE the sealed box (relay-
   blind), slots are HMAC-blind, contact export carries public keys only, and
   the seed never travels. But: (a) group sender identity is forgeable
   (bearer-key + unbound `frame.From`, MLS unwired) — the biggest identity
   gap; (b) the online IM pipe bridge drops the transport-authenticated peer
   ID, so `From` claims are unverified; (c) in the blind-envelope design
   `sender_pubkey` is a plaintext field = one stable global identity across
   all recipients (documented field; correlation risk noted, not a new
   finding). Contact lists/group membership stay local (loopback,
   no-origin-gated) except the by-design public-group roster.

3. **恶意刷贡献值 (contribution farming)** — Findings MBXIM-3, MBXIM-5,
   MBXIM-11. The ledger QuotaHook itself is LedgerStorageAudit's slice;
   within this slice the farmable surfaces are capacity accounting: NO
   per-sender accounting exists in the live stores (one identity consumes a
   victim's entire 1024-envelope quota / stuffs slots to 128 with unackable
   garbage), expired blind envelopes occupy quota forever (no GC caller), and
   the only per-sender quota model in the repo (RelayQueue) is dead code.
   Anti-forgery/anti-replay of DELIVERY is solid: 128-bit random envelope
   IDs, 32-byte random ack tokens with relay-visible hashes only
   (sha256(preimage) infeasible), token-gated ack (a malicious relay cannot
   delete early), sender Ed25519 signature + AAD binding inside every sealed
   offline box, idempotent receipt files (dedup across replica redelivery and
   restart verified by repo tests).

4. **插件攻击 (plugin attacks)** — Findings MBXIM-3, MBXIM-4, MBXIM-5(4).
   CoreHost mailbox surface: sender key is forced to the publisher identity
   (not caller-supplied) ✓, protocol namespace checked against capability
   scope ✓, WASM pull limit hardcoded 64 ✓. Gaps: recipient/EnvelopeID/
   expire_at are caller-chosen → first-putter-wins ID collisions and the
   (protocol,ciphertext)-only idempotency trap (silent drop for second
   recipient, frozen expiry); no ciphertext size cap in the blind store
   (guest-memory-bounded via wasm, unbounded via IPC/builtin); no ack host
   function → dead envelopes accumulate (MBXIM-3). Distribution pipeline:
   no mailbox-specific issues in this slice.

5. **Other attack surfaces** — MBXIM-6 (ratchet garbage desync), MBXIM-2
   (epoch-key hijack), MBXIM-7 (unbounded remote state + error oracle),
   MBXIM-8 (seed entropy), MBXIM-9 (Seq collision / add-only membership),
   MBXIM-10 (sync starvation), MBXIM-13 (clock skew). Verified-clean: Noise
   XX/IK correctness, sealed-offline AAD bindings (cross-contact/day/ID
   replay all rejected), per-message offline ratchet re-init with key
   zeroization, skipped-key handling for out-of-order delivery, slot
   day-boundary alignment (no lost-message window), "sealed before ack"
   ordering, slot RPC strict field exclusivity + frame size caps.

## Verification log

- `go test ./poc/blind_mailbox_im/ -v` — 8/8 PASS (blind store ×3, slot
  store ×2, ratchet ×2, group+sealed-offline ×3 incl. one combined file).
- `go test ./pkg/mailbox/... ./plugins/im/...` — PASS (audit commit green).
- All CONFIRMED findings traced end-to-end in code at the cited locations.