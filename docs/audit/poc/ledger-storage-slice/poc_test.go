// PoC tests for the ledger/CAS/drive/voice slice of the Salp audit.
// Run: cd poc/ledger-storage-slice && go test -v ./...
package poc

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"math"
	"net"
	"os"
	"testing"
	"time"

	"github.com/w3743/salp/pkg/cas"
	"github.com/w3743/salp/pkg/routing"
	"github.com/w3743/salp/plugins/drive"
	"github.com/w3743/salp/plugins/ledger"
	"github.com/w3743/salp/plugins/voice"
)

func keypair(t *testing.T) (pubB64, privB64 string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(pub), base64.RawURLEncoding.EncodeToString(priv)
}

func signTransfer(t *testing.T, tr ledger.ContributionTransfer, privB64 string) ledger.ContributionTransfer {
	t.Helper()
	sig, err := ledger.SignBytesB64(privB64, ledger.CanonicalTransferBytes(tr))
	if err != nil {
		t.Fatal(err)
	}
	tr.SigB64 = sig
	return tr
}

// servePipe starts svc.Serve on one end of a net.Pipe and returns the client end.
func servePipe(t *testing.T, svc interface {
	Serve(ctx context.Context, conn net.Conn) error
}) net.Conn {
	t.Helper()
	c1, c2 := net.Pipe()
	go func() { _ = svc.Serve(context.Background(), c2) }()
	return c1
}

// 1a. Anti-replay: the SAME signed transfer is credited N times (no TransferID
// dedup). Each replay debits the sender, so N is bounded by balance, not by ID.
func TestReplaySameTransferNCredited(t *testing.T) {
	fromPub, fromPriv := keypair(t)
	toPub := "bob"

	l := ledger.NewLedger()
	if err := l.Credit(fromPub, 3*ledger.MaxContributionTransferCents); err != nil {
		t.Fatal(err)
	}
	svc := ledger.NewService(l)
	conn := servePipe(t, svc)
	defer conn.Close()

	tr := ledger.ContributionTransfer{
		Version: 1, TransferID: "same-id-1", FromPub: fromPub, ToPub: toPub,
		AmountCents: ledger.MaxContributionTransferCents, Timestamp: time.Now().Unix(),
	}
	tr = signTransfer(t, tr, fromPriv)

	// Replay the identical signed frame 3 times.
	for i := 1; i <= 3; i++ {
		resp, err := ledger.SendTransfer(conn, tr)
		if err != nil {
			t.Fatalf("replay %d: %v", i, err)
		}
		if resp["ok"] != true {
			t.Fatalf("replay %d rejected: %v", i, resp)
		}
	}
	if got := l.Balance(toPub); got != 3*ledger.MaxContributionTransferCents {
		t.Fatalf("REPLAY CONFIRMED: receiver credited %d for ONE signed transfer", got)
	}
	// Balance is the only bound: a 4th replay of the same frame now fails.
	resp, err := ledger.SendTransfer(conn, tr)
	if err != nil {
		t.Fatal(err)
	}
	if resp["ok"] != false {
		t.Fatalf("expected 4th replay to fail on empty balance, got %v", resp)
	}
	t.Logf("replay bounded only by sender balance: %v", resp["error"])

	// Skew window bound: ts just inside/outside ±600s.
	old := tr
	old.Timestamp = time.Now().Unix() - 601
	old = signTransfer(t, old, fromPriv)
	if err := l.Credit(fromPub, ledger.MaxContributionTransferCents); err != nil {
		t.Fatal(err)
	}
	resp, _ = ledger.SendTransfer(conn, old)
	if resp["ok"] != false {
		t.Fatalf("stale transfer (ts-601s) should be outside skew window: %v", resp)
	}
}

// 1b. Per-node ledgers with no global settlement: one signature is credited on
// EVERY ledger it is presented to.
func TestSameTransferCreditedOnTwoNodes(t *testing.T) {
	fromPub, fromPriv := keypair(t)
	toPub := "bob"

	node1 := ledger.NewLedger()
	node2 := ledger.NewLedger()
	// Seed the sender on both nodes' ledgers (e.g. via each node's local admin API).
	_ = node1.Credit(fromPub, ledger.MaxContributionTransferCents)
	_ = node2.Credit(fromPub, ledger.MaxContributionTransferCents)

	svc1, svc2 := ledger.NewService(node1), ledger.NewService(node2)
	c1 := servePipe(t, svc1)
	c2 := servePipe(t, svc2)
	defer c1.Close()
	defer c2.Close()

	tr := signTransfer(t, ledger.ContributionTransfer{
		Version: 1, TransferID: "one-signature", FromPub: fromPub, ToPub: toPub,
		AmountCents: ledger.MaxContributionTransferCents, Timestamp: time.Now().Unix(),
	}, fromPriv)

	r1, err := ledger.SendTransfer(c1, tr)
	if err != nil || r1["ok"] != true {
		t.Fatalf("node1: %v %v", r1, err)
	}
	r2, err := ledger.SendTransfer(c2, tr)
	if err != nil || r2["ok"] != true {
		t.Fatalf("node2: %v %v", r2, err)
	}
	// One Ed25519 signature produced 2x credit network-wide.
	if node1.Balance(toPub)+node2.Balance(toPub) != 2*ledger.MaxContributionTransferCents {
		t.Fatalf("cross-node duplication failed: %d", node1.Balance(toPub)+node2.Balance(toPub))
	}
	t.Logf("CONFIRMED: one signature credited %d total across 2 ledgers",
		node1.Balance(toPub)+node2.Balance(toPub))
}

// 1c. No per-peer/per-day rate cap: unlimited 500000-cent transfers back-to-back
// inside the skew window (only the balance stops you).
func TestNoPerPeerRateCap(t *testing.T) {
	fromPub, fromPriv := keypair(t)
	l := ledger.NewLedger()
	_ = l.Credit(fromPub, 20*ledger.MaxContributionTransferCents)
	svc := ledger.NewService(l)
	conn := servePipe(t, svc)
	defer conn.Close()

	ok := 0
	for i := range 20 {
		tr := signTransfer(t, ledger.ContributionTransfer{
			Version: 1, TransferID: string(rune('a' + i)), FromPub: fromPub, ToPub: "bob",
			AmountCents: ledger.MaxContributionTransferCents, Timestamp: time.Now().Unix(),
		}, fromPriv)
		resp, err := ledger.SendTransfer(conn, tr)
		if err != nil {
			t.Fatal(err)
		}
		if resp["ok"] == true {
			ok++
		}
	}
	if ok != 20 {
		t.Fatalf("expected 20 accepted transfers, got %d", ok)
	}
	t.Log("CONFIRMED: 20x max-size transfers accepted with no per-day/per-peer cap")
}

// 1c (cont). Zero/negative amounts rejected; self-transfer A->A accepted by the
// WIRE path (ok:true no-op) even though Verify() rejects it.
func TestWirePathMoreLenientThanVerify(t *testing.T) {
	aPub, aPriv := keypair(t)
	l := ledger.NewLedger()
	_ = l.Credit(aPub, 100)
	svc := ledger.NewService(l)
	conn := servePipe(t, svc)
	defer conn.Close()

	// Version=2 (not checked on wire; Version not even in the signed bytes).
	tr := signTransfer(t, ledger.ContributionTransfer{
		Version: 2, TransferID: "v2", FromPub: aPub, ToPub: "bob",
		AmountCents: 10, Timestamp: time.Now().Unix(),
	}, aPriv)
	resp, err := ledger.SendTransfer(conn, tr)
	if err != nil {
		t.Fatal(err)
	}
	if resp["ok"] != true {
		t.Fatalf("wire rejected Version=2: %v", resp)
	}
	if err := tr.Verify(); err == nil {
		t.Fatal("Verify() accepted Version=2, expected rejection")
	}
	t.Log("CONFIRMED: wire accepts Version=2 which Verify() rejects")

	// Self-transfer A->A: wire ok:true (no-op), Verify() rejects.
	self := signTransfer(t, ledger.ContributionTransfer{
		Version: 1, TransferID: "self", FromPub: aPub, ToPub: aPub,
		AmountCents: 10, Timestamp: time.Now().Unix(),
	}, aPriv)
	resp, err = ledger.SendTransfer(conn, self)
	if err != nil {
		t.Fatal(err)
	}
	if resp["ok"] != true {
		t.Fatalf("wire rejected self-transfer: %v", resp)
	}
	if err := self.Verify(); err == nil {
		t.Fatal("Verify() accepted From==To, expected rejection")
	}
	t.Log("CONFIRMED: wire accepts A->A self-transfer as ok:true no-op")

	// Zero amount rejected on wire.
	zero := signTransfer(t, ledger.ContributionTransfer{
		Version: 1, TransferID: "zero", FromPub: aPub, ToPub: "bob",
		AmountCents: 0, Timestamp: time.Now().Unix(),
	}, aPriv)
	resp, _ = ledger.SendTransfer(conn, zero)
	if resp["ok"] != false {
		t.Fatalf("zero amount accepted: %v", resp)
	}
}

// 1c (cont). Quote/Allow int64 overflow: oversized prices or byte counts flip
// the charge sign — a huge flow can CREDIT the balance instead of debiting it.
func TestQuoteOverflowInvertsCharge(t *testing.T) {
	ctx := context.Background()

	// Case 1: price*MiB overflows to exactly 0 -> flow becomes free.
	l1 := ledger.NewLedger()
	_ = l1.SetCost(routing.FlowChat, 1<<62)
	_ = l1.Credit("alice", 100)
	if err := l1.Allow(ctx, routing.FlowChat, "alice", 4<<20); err != nil {
		t.Fatalf("4MiB at price 2^62: %v", err)
	}
	if l1.Balance("alice") != 100 {
		t.Fatalf("expected free (overflow-to-zero) charge, balance=%d", l1.Balance("alice"))
	}
	t.Log("CONFIRMED: price 2^62 x 4MiB overflows cost to 0 -> flow is free")

	// Case 2: bytes just under 2^63 make (bytes + MiB - 1) wrap negative ->
	// negative mib -> with a large price the cost goes NEGATIVE -> Allow
	// credits the balance instead of debiting it.
	l2 := ledger.NewLedger()
	_ = l2.SetCost(routing.FlowChat, (1<<21)+1)
	_ = l2.Credit("alice", 100)
	before := l2.Balance("alice")
	hugeBytes := int64(math.MaxInt64) - (1 << 20) + 2 // == 2^63-2^20+1; bytes + MiB - 1 == 2^63 -> wraps
	err := l2.Allow(ctx, routing.FlowChat, "alice", hugeBytes)
	if err != nil {
		t.Fatalf("huge-bytes allow: %v", err)
	}
	after := l2.Balance("alice")
	if after <= before {
		t.Fatalf("expected overflow to CREDIT balance, before=%d after=%d", before, after)
	}
	t.Logf("CONFIRMED: %d-byte flow changed balance %d -> %d (negative cost credited +2^43)",
		hugeBytes, before, after)

	// Case 3: garbage-but-positive cost: MaxInt64 bytes at price 2^62 "costs" 2^62.
	l2b := ledger.NewLedger()
	_ = l2b.SetCost(routing.FlowChat, 1<<62)
	_ = l2b.Credit("alice", 100)
	if err := l2b.Allow(ctx, routing.FlowChat, "alice", 1<<63-1); err == nil {
		t.Fatal("expected absurd charge to be rejected on small balance")
	} else {
		t.Logf("garbage charge magnitude: %v", err)
	}

	// Refund is unpaired: credits without any recorded charge, re-rounding up.
	l3 := ledger.NewLedger()
	_ = l3.SetCost(routing.FlowChat, 1)
	l3.Refund("alice", routing.FlowChat, 2<<20) // charged 0, refunded 2 MiB
	if l3.Balance("alice") != 2 {
		t.Fatalf("unpaired refund: %d", l3.Balance("alice"))
	}
	t.Log("CONFIRMED: Refund credits with no charge linkage (2 units from thin air)")
}

// 1e. Ack binding: the ack signs only its OWN timestamp; nothing freshness-checks
// it, and it does not bind the transfer's timestamp. An ack replayed years later
// still verifies.
func TestAckReplayForeverValid(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	toPub := base64.RawURLEncoding.EncodeToString(pub)
	privB64 := base64.RawURLEncoding.EncodeToString(priv)
	fromPub, _ := keypair(t)
	ack := ledger.ContributionTransferAck{
		TransferID: "tx-old", FromPub: fromPub, ToPub: toPub,
		AmountCents: 100,
		Timestamp:   time.Now().AddDate(-10, 0, 0).Unix(), // ten years ago
	}
	sig, err := ledger.SignBytesB64(privB64, ledger.CanonicalAckBytes(ack))
	if err != nil {
		t.Fatal(err)
	}
	ack.SigB64 = sig
	if err := ack.Verify(toPub); err != nil {
		t.Fatalf("ack should verify despite ancient timestamp: %v", err)
	}
	t.Log("CONFIRMED: ack with 10-year-old timestamp still verifies (no skew/freshness check)")

	// Ack does not bind the transfer timestamp: two different transfers
	// (same ID/amounts, different ts) admit the identical ack payload.
	ack1 := ledger.ContributionTransferAck{TransferID: "x", FromPub: fromPub, ToPub: toPub, AmountCents: 5, Timestamp: 1}
	ack2 := ledger.ContributionTransferAck{TransferID: "x", FromPub: fromPub, ToPub: toPub, AmountCents: 5, Timestamp: 2}
	if string(ledger.CanonicalAckBytes(ack1)[:len(ledger.CanonicalAckBytes(ack1))-8]) !=
		string(ledger.CanonicalAckBytes(ack2)[:len(ledger.CanonicalAckBytes(ack2))-8]) {
		t.Fatal("ack payload prefix should be identical modulo ts")
	}
	t.Log("CONFIRMED: ack payload binds no transfer-timestamp; only its own receiver-chosen ts")
}

// 3. Drive wire: any peer that opens the protocol lists ALL groups' records and
// pulls any chunk (global chunk map, group scope only on records). put_chunk
// grows memory without bound; no billing (CheckQuotas is dead code).
func TestDriveWireLeaksAllGroupsAndUnbounded(t *testing.T) {
	svc := drive.NewService(nil)
	data1 := []byte("group-one-secret-data")
	data2 := []byte("group-two-secret-data")
	rec1, err := svc.StoreGroupFile("team-alpha", "secret.txt", data1, 2)
	if err != nil {
		t.Fatal(err)
	}
	rec2, err := svc.StoreGroupFile("team-beta", "other.txt", data2, 2)
	if err != nil {
		t.Fatal(err)
	}

	conn := servePipe(t, svc)
	defer conn.Close()

	// "list" from a remote peer returns BOTH groups (no scoping on the wire).
	resp, err := drive.CallStream(conn, "list", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	files, _ := resp["files"].([]any)
	groups := map[string]bool{}
	for _, f := range files {
		m, _ := f.(map[string]any)
		g, _ := m["group_id"].(string)
		groups[g] = true
		if m["name"] != nil {
			t.Logf("  leaked record: group=%q name=%v size=%v sha=%v", g, m["name"], m["size"], m["sha256"])
		}
	}
	if !groups["team-alpha"] || !groups["team-beta"] {
		t.Fatalf("expected both groups in list, got %v", groups)
	}
	t.Log("CONFIRMED: drive 'list' leaks every group's file records to any peer")

	// Cross-group chunk fetch by hash (content readable without the record).
	resp, err = drive.CallStream(conn, "get_chunk", rec2.ChunkHashes[0], nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp["ok"] != true {
		t.Fatalf("cross-group get_chunk failed: %v", resp)
	}
	t.Logf("CONFIRMED: chunk of team-beta fetchable by any peer: hash=%s", rec2.ChunkHashes[0][:16])

	// Unbounded put_chunk: 200 unique chunks accepted, nothing evicted or billed.
	for i := range 200 {
		payload := []byte{byte(i), byte(i >> 8), byte(i >> 16)}
		r, err := drive.CallStream(conn, "put_chunk", "", payload)
		if err != nil {
			t.Fatal(err)
		}
		if r["ok"] != true {
			t.Fatalf("put_chunk %d rejected: %v", i, r)
		}
	}
	t.Log("CONFIRMED: 200 unique chunks accepted with no cap/eviction/billing")

	// Same-name-different-content overwrites the file record (fileID=sha256(data),
	// but Name is not part of the ID; identical content across groups flips GroupID).
	_, err = svc.StoreGroupFile("team-gamma", "secret.txt", data1, 2)
	if err != nil {
		t.Fatal(err)
	}
	rec, _, err := svc.ReadFile(rec1.FileID)
	if err != nil {
		t.Fatal(err)
	}
	if rec.GroupID != "team-gamma" {
		t.Fatalf("expected record GroupID flip to team-gamma, got %q", rec.GroupID)
	}
	t.Log("CONFIRMED: re-storing identical content under another group flips the record's GroupID")
}

// 6. Voice: sender signature is never verified — any room-key holder forges
// SenderPub/SenderName/Timestamp; frames replay freely. Also the shipped
// builtin wiring's keyResolver always returns false, so protocol ingestion
// fails on every frame in the desktop build.
func TestVoiceForgedSenderAndReplay(t *testing.T) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	resolver := func(groupID string, epoch uint64) ([]byte, bool) { return key, true }
	svc := voice.NewService("me", "me", resolver)

	victimPub := "victim-sign-pub"
	padded, _, err := voice.PadCBR("audio/webm", []byte("hello voice"))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Unix()
	// Attacker knows the room key; claims to be the victim, no signature at all.
	cipherB64, err := voice.SealPayload(key, "g1", 1, 7, victimPub, now, padded)
	if err != nil {
		t.Fatal(err)
	}
	forged := voice.VoiceFrame{
		Seq: 7, GroupID: "g1", SenderPub: victimPub, SenderName: "Totally The Victim",
		KeyEpoch: 1, CipherB64: cipherB64, Timestamp: now, // SigB64 empty
	}
	dec, err := svc.IngestFrame(forged)
	if err != nil {
		t.Fatalf("forged frame rejected: %v", err)
	}
	if dec.SenderPub != victimPub || dec.SenderName != "Totally The Victim" {
		t.Fatalf("unexpected dec: %+v", dec)
	}
	t.Log("CONFIRMED: frame with empty SigB64 claiming victim's identity ingested")

	// Replay the identical frame.
	if _, err := svc.IngestFrame(forged); err != nil {
		t.Fatalf("replay rejected: %v", err)
	}
	view := svc.RoomView("g1")
	if len(view.Participants) == 0 {
		t.Log("note: participants list is join-managed; frames still accumulate")
	}
	t.Log("CONFIRMED: identical frame replayed and ingested again (no seq/dedup check)")

	// Shipped builtin wiring: resolver always (nil,false) -> every frame fails.
	builtin := voice.NewService("me", "me", func(string, uint64) ([]byte, bool) { return nil, false })
	if _, err := builtin.IngestFrame(forged); err == nil {
		t.Fatal("expected builtin-wiring frame to fail")
	} else {
		t.Logf("CONFIRMED: builtin wiring keyResolver blocks all frames: %v", err)
	}
}

// 2. CAS: Get re-verifies on disk; a corrupted .blk is caught on read but
// HasBlock still says "present". Swarm-style verification is per-block.
func TestCASCorruptionCaughtOnGetButNotHas(t *testing.T) {
	dir := t.TempDir()
	s, err := cas.OpenStore(dir, cas.DefaultBlockSize)
	if err != nil {
		t.Fatal(err)
	}
	hash, err := s.PutBlock([]byte("payload-bytes"))
	if err != nil {
		t.Fatal(err)
	}
	// Corrupt the file on disk in place.
	path := dir + "/" + hash + ".blk"
	raw, _ := os.ReadFile(path)
	for i := range raw {
		raw[i] ^= 0xFF
	}
	_ = os.WriteFile(path, raw, 0o600)

	if !s.HasBlock(hash) {
		t.Fatal("HasBlock should report present (stat-only)")
	}
	if _, err := s.GetBlock(hash); err == nil {
		t.Fatal("GetBlock should fail on corrupted file")
	}
	t.Log("CONFIRMED: corrupted .blk -> HasBlock=true but GetBlock fails (no self-heal)")
}
