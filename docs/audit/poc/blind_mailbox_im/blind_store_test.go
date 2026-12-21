//go:build auditpoc

// PoC: blind-envelope Store findings.
//
//  1. Expired envelopes are never GC'd in production (DeleteExpired has no
//     caller; there is no ack path outside tests) yet they keep counting
//     against per-recipient and total capacity -> permanent quota leak.
//  2. PutEnvelope idempotency compares only (protocol, ciphertext): a put
//     with a known ID + same ciphertext/protocol but a DIFFERENT recipient
//     silently succeeds without storing anything for that recipient.
//  3. A single malicious sender can exhaust a victim's per-recipient quota
//     (sender_pubkey is not authenticated or rate-limited by the store).
package blindmailboxpoc

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/w3743/salp/pkg/mailbox"
)

func TestExpiredEnvelopesLeakQuotaForever(t *testing.T) {
	s, err := mailbox.NewStore("")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	rec := []byte("victim-pub")

	// Default maxPerRecipient is 1024; fill it with short-lived envelopes.
	for i := range 1024 {
		env := mailbox.BlindEnvelope{
			EnvelopeID:      strings.Repeat("e", 4) + string(rune('a'+i%26)) + itoa(i),
			ProtocolID:      "/salp/official/im/1.0",
			RecipientPubKey: rec,
			Ciphertext:      []byte("payload"),
			ExpireAt:        time.Now().Add(time.Second).Unix(),
		}
		if err := s.PutEnvelope(ctx, env); err != nil {
			t.Fatalf("put %d: %v", i, err)
		}
	}
	time.Sleep(1100 * time.Millisecond) // let them expire

	// Pull correctly skips them...
	got, err := s.PullEnvelopes(ctx, "/salp/official/im/1.0", rec, "", 10)
	if err != nil || len(got) != 0 {
		t.Fatalf("expired envelopes visible on pull: %v %v", got, err)
	}
	// ...but they still occupy the recipient quota: a new envelope is rejected.
	err = s.PutEnvelope(ctx, mailbox.BlindEnvelope{
		EnvelopeID: "fresh", ProtocolID: "/p", RecipientPubKey: rec,
		Ciphertext: []byte("live"), ExpireAt: time.Now().Add(time.Hour).Unix(),
	})
	if err == nil || !strings.Contains(err.Error(), "recipient capacity") {
		t.Fatalf("expected recipient capacity leak, got %v", err)
	}
	if s.Len() != 1024 {
		t.Fatalf("store should still hold 1024 dead envelopes, got %d", s.Len())
	}
	// The only remedy is DeleteExpired, which no production code calls.
	if n := s.DeleteExpired(0); n != 1024 {
		t.Fatalf("DeleteExpired removed %d, want 1024", n)
	}
	if err := s.PutEnvelope(ctx, mailbox.BlindEnvelope{
		EnvelopeID: "fresh", ProtocolID: "/p", RecipientPubKey: rec,
		Ciphertext: []byte("live"), ExpireAt: time.Now().Add(time.Hour).Unix(),
	}); err != nil {
		t.Fatalf("quota not reclaimed after manual GC: %v", err)
	}
}

func TestIdempotentPutIgnoresRecipientAndExpiry(t *testing.T) {
	s, _ := mailbox.NewStore("")
	ctx := context.Background()
	exp := time.Now().Add(time.Hour).Unix()

	first := mailbox.BlindEnvelope{
		EnvelopeID: "id-1", ProtocolID: "/p", RecipientPubKey: []byte("alice"),
		Ciphertext: []byte("same-bytes"), ExpireAt: exp,
	}
	if err := s.PutEnvelope(ctx, first); err != nil {
		t.Fatal(err)
	}
	// Same ID, same ciphertext, same protocol, DIFFERENT recipient + expiry:
	// store reports success but nothing is stored for "bob".
	dup := first
	dup.RecipientPubKey = []byte("bob")
	dup.ExpireAt = exp + 7*24*3600
	if err := s.PutEnvelope(ctx, dup); err != nil {
		t.Fatalf("dup put returned %v", err)
	}
	got, _ := s.PullEnvelopes(ctx, "/p", []byte("bob"), "", 10)
	if len(got) != 0 {
		t.Fatalf("bob unexpectedly received %+v", got)
	}
	// And the original recipient's expiry was NOT extended either.
	orig, _ := s.PullEnvelopes(ctx, "/p", []byte("alice"), "", 10)
	if len(orig) != 1 || orig[0].ExpireAt != exp {
		t.Fatalf("alice envelope mutated: %+v", orig)
	}
}

func TestSingleSenderFillsVictimQuota(t *testing.T) {
	s, _ := mailbox.NewStore("")
	ctx := context.Background()
	victim := []byte("victim-pub")
	// The store authenticates no sender: the same "sender" can fill the whole
	// per-recipient budget (1024), locking out every legitimate sender.
	for i := range 1024 {
		err := s.PutEnvelope(ctx, mailbox.BlindEnvelope{
			EnvelopeID:      itoa(i),
			ProtocolID:      "/p",
			RecipientPubKey: victim,
			SenderPubKey:    []byte("one-bad-actor"), // identical for all 1024
			Ciphertext:      []byte("spam"),
		})
		if err != nil {
			t.Fatalf("spam put %d: %v", i, err)
		}
	}
	err := s.PutEnvelope(ctx, mailbox.BlindEnvelope{
		EnvelopeID: "legit", ProtocolID: "/p", RecipientPubKey: victim,
		SenderPubKey: []byte("good-sender"), Ciphertext: []byte("hi"),
	})
	if err == nil || !strings.Contains(err.Error(), "recipient capacity") {
		t.Fatalf("legitimate sender locked out: %v", err)
	}
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var b [20]byte
	pos := len(b)
	for i > 0 {
		pos--
		b[pos] = byte('0' + i%10)
		i /= 10
	}
	return string(b[pos:])
}
