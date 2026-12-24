package mailbox

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestMailboxM11M13Envelopes(t *testing.T) {
	ctx := context.Background()
	s, err := NewStore("")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	recA := []byte(strings.Repeat("a", 32))
	recB := []byte(strings.Repeat("b", 32))
	ct := []byte("payload")

	// M11: oversized ciphertext rejected.
	big := BlindEnvelope{SenderPubKey: []byte("sender-1"), EnvelopeID: "e-big", ProtocolID: "/p/x", RecipientPubKey: recA, Ciphertext: make([]byte, (1<<20)+1), ExpireAt: now.Add(time.Hour).Unix()}
	if err := s.PutEnvelope(ctx, big); err == nil {
		t.Fatal("oversized ciphertext accepted")
	}

	// M11: lazy eviction frees quota between GC passes.
	exp := BlindEnvelope{SenderPubKey: []byte("sender-1"), EnvelopeID: "e-exp", ProtocolID: "/p/x", RecipientPubKey: recA, Ciphertext: ct, ExpireAt: now.Add(-time.Minute).Unix()}
	// ExpireAt in the past is rejected at the door; store an entry that
	// expires by moving the clock instead.
	s.now = func() time.Time { return now }
	expLive := exp
	expLive.ExpireAt = now.Add(2 * time.Second).Unix()
	if err := s.PutEnvelope(ctx, expLive); err != nil {
		t.Fatal(err)
	}
	if s.Len() != 1 {
		t.Fatalf("store len = %d", s.Len())
	}
	s.now = func() time.Time { return now.Add(time.Minute) }
	live := BlindEnvelope{SenderPubKey: []byte("sender-1"), EnvelopeID: "e-live", ProtocolID: "/p/x", RecipientPubKey: recA, Ciphertext: ct, ExpireAt: now.Add(time.Hour).Unix()}
	if err := s.PutEnvelope(ctx, live); err != nil {
		t.Fatal(err)
	}
	if s.Len() != 1 {
		t.Fatalf("expired envelope not evicted lazily: len=%d", s.Len())
	}

	// M13: same id/ct/protocol under a different recipient is a collision.
	coll := BlindEnvelope{SenderPubKey: []byte("sender-1"), EnvelopeID: "e-live", ProtocolID: "/p/x", RecipientPubKey: recB, Ciphertext: ct, ExpireAt: now.Add(time.Hour).Unix()}
	err = s.PutEnvelope(ctx, coll)
	if err == nil || !strings.Contains(err.Error(), "recipient") {
		t.Fatalf("recipient collision error wrong: %v", err)
	}
	// M13: later expiry extends the TTL.
	extend := BlindEnvelope{SenderPubKey: []byte("sender-1"), EnvelopeID: "e-live", ProtocolID: "/p/x", RecipientPubKey: recA, Ciphertext: ct, ExpireAt: now.Add(2 * time.Hour).Unix()}
	if err := s.PutEnvelope(ctx, extend); err != nil {
		t.Fatalf("ttl extension rejected: %v", err)
	}
	// M13: earlier expiry is rejected.
	shrink := BlindEnvelope{SenderPubKey: []byte("sender-1"), EnvelopeID: "e-live", ProtocolID: "/p/x", RecipientPubKey: recA, Ciphertext: ct, ExpireAt: now.Add(30 * time.Minute).Unix()}
	if err := s.PutEnvelope(ctx, shrink); err == nil {
		t.Fatal("expiry shrink accepted")
	}
	// M13: identical repeat stays idempotent.
	if err := s.PutEnvelope(ctx, extend); err != nil {
		t.Fatalf("idempotent repeat rejected: %v", err)
	}
}

func TestBlindStoreSenderRateLimit(t *testing.T) {
	ctx := context.Background()
	s, err := NewStore("")
	if err != nil {
		t.Fatal(err)
	}
	sender := []byte("sender-key-material-32-bytes-long!")
	recipient := []byte("recipient-key-material-32-bytes-x!")
	exp := time.Now().Add(time.Hour).Unix()
	for i := 0; i < 60; i++ {
		env := BlindEnvelope{
			EnvelopeID:      fmt.Sprintf("e-%03d", i),
			ProtocolID:      "/p/x",
			RecipientPubKey: recipient,
			SenderPubKey:    sender,
			Ciphertext:      []byte("ct"),
			ExpireAt:        exp,
		}
		if err := s.PutEnvelope(ctx, env); err != nil {
			t.Fatalf("put %d rejected: %v", i, err)
		}
	}
	env := BlindEnvelope{
		EnvelopeID:      "e-overflow",
		ProtocolID:      "/p/x",
		RecipientPubKey: recipient,
		SenderPubKey:    sender,
		Ciphertext:      []byte("ct"),
		ExpireAt:        exp,
	}
	if err := s.PutEnvelope(ctx, env); err == nil {
		t.Fatal("sender window exceeded but accepted")
	}
	// A different sender keeps its own budget.
	env.SenderPubKey = []byte("other-sender-key-material-32-bytes!")
	env.EnvelopeID = "e-other"
	if err := s.PutEnvelope(ctx, env); err != nil {
		t.Fatalf("second sender rejected: %v", err)
	}
}

func TestMailboxI10SenderAndReplicaBounds(t *testing.T) {
	ctx := context.Background()
	s, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	noSender := BlindEnvelope{
		EnvelopeID: "ns", ProtocolID: "/p", RecipientPubKey: []byte("r"),
		Ciphertext: []byte("c"),
	}
	if err := s.PutEnvelope(ctx, noSender); err == nil {
		t.Fatal("envelope without sender accepted")
	}
	peers := make([]string, MaxReplicaPeers+1)
	for i := range peers {
		peers[i] = string(rune('a' + i))
	}
	tooMany := BlindEnvelope{
		EnvelopeID: "rm", ProtocolID: "/p", RecipientPubKey: []byte("r"),
		SenderPubKey: []byte("s"), Ciphertext: []byte("c"), ReplicaPeers: peers,
	}
	if err := s.PutEnvelope(ctx, tooMany); err == nil {
		t.Fatal("oversized replica list accepted")
	}
	ok := tooMany
	ok.EnvelopeID = "ok"
	ok.ReplicaPeers = peers[:MaxReplicaPeers]
	if err := s.PutEnvelope(ctx, ok); err != nil {
		t.Fatalf("bounded replica list: %v", err)
	}
}
