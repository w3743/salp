package mailbox

import (
	"context"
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
	big := BlindEnvelope{EnvelopeID: "e-big", ProtocolID: "/p/x", RecipientPubKey: recA, Ciphertext: make([]byte, (1<<20)+1), ExpireAt: now.Add(time.Hour).Unix()}
	if err := s.PutEnvelope(ctx, big); err == nil {
		t.Fatal("oversized ciphertext accepted")
	}

	// M11: lazy eviction frees quota between GC passes.
	exp := BlindEnvelope{EnvelopeID: "e-exp", ProtocolID: "/p/x", RecipientPubKey: recA, Ciphertext: ct, ExpireAt: now.Add(-time.Minute).Unix()}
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
	live := BlindEnvelope{EnvelopeID: "e-live", ProtocolID: "/p/x", RecipientPubKey: recA, Ciphertext: ct, ExpireAt: now.Add(time.Hour).Unix()}
	if err := s.PutEnvelope(ctx, live); err != nil {
		t.Fatal(err)
	}
	if s.Len() != 1 {
		t.Fatalf("expired envelope not evicted lazily: len=%d", s.Len())
	}

	// M13: same id/ct/protocol under a different recipient is a collision.
	coll := BlindEnvelope{EnvelopeID: "e-live", ProtocolID: "/p/x", RecipientPubKey: recB, Ciphertext: ct, ExpireAt: now.Add(time.Hour).Unix()}
	err = s.PutEnvelope(ctx, coll)
	if err == nil || !strings.Contains(err.Error(), "recipient") {
		t.Fatalf("recipient collision error wrong: %v", err)
	}
	// M13: later expiry extends the TTL.
	extend := BlindEnvelope{EnvelopeID: "e-live", ProtocolID: "/p/x", RecipientPubKey: recA, Ciphertext: ct, ExpireAt: now.Add(2 * time.Hour).Unix()}
	if err := s.PutEnvelope(ctx, extend); err != nil {
		t.Fatalf("ttl extension rejected: %v", err)
	}
	// M13: earlier expiry is rejected.
	shrink := BlindEnvelope{EnvelopeID: "e-live", ProtocolID: "/p/x", RecipientPubKey: recA, Ciphertext: ct, ExpireAt: now.Add(30 * time.Minute).Unix()}
	if err := s.PutEnvelope(ctx, shrink); err == nil {
		t.Fatal("expiry shrink accepted")
	}
	// M13: identical repeat stays idempotent.
	if err := s.PutEnvelope(ctx, extend); err != nil {
		t.Fatalf("idempotent repeat rejected: %v", err)
	}
}
