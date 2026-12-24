package mailbox

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"
)

func TestStorePutPullAckPaging(t *testing.T) {
	s, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	recipient := []byte("recipient-pub")
	for i, id := range []string{"e1", "e2", "e3"} {
		env := BlindEnvelope{
			EnvelopeID:      id,
			ProtocolID:      "/salp/official/im/1.0",
			RecipientPubKey: recipient,
			SenderPubKey:    []byte("sender"),
			Ciphertext:      []byte{byte(i), 0xff, 0x00, 0x01},
			ExpireAt:        time.Now().Add(time.Hour).Unix(),
		}
		if err := s.PutEnvelope(ctx, env); err != nil {
			t.Fatalf("put %s: %v", id, err)
		}
	}
	// Idempotent put of identical envelope.
	if err := s.PutEnvelope(ctx, BlindEnvelope{SenderPubKey: []byte("sender-1"), EnvelopeID: "e1", ProtocolID: "/salp/official/im/1.0", RecipientPubKey: recipient, Ciphertext: []byte{0, 0xff, 0x00, 0x01}, ExpireAt: time.Now().Add(time.Hour).Unix()}); err != nil {
		t.Fatalf("idempotent put: %v", err)
	}
	page1, err := s.PullEnvelopes(ctx, "/salp/official/im/1.0", recipient, "", 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(page1) != 2 || page1[0].EnvelopeID != "e1" || page1[1].EnvelopeID != "e2" {
		t.Fatalf("page1 = %+v", page1)
	}
	page2, err := s.PullEnvelopes(ctx, "/salp/official/im/1.0", recipient, CursorFor(page1[1]), 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(page2) != 1 || page2[0].EnvelopeID != "e3" {
		t.Fatalf("page2 = %+v", page2)
	}
	if err := s.AckEnvelope(ctx, "e2"); err != nil {
		t.Fatal(err)
	}
	if err := s.AckEnvelope(ctx, "e2"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected not found, got %v", err)
	}
	if s.Len() != 2 {
		t.Fatalf("len = %d", s.Len())
	}
}

func TestStorePersistsAndExpires(t *testing.T) {
	dir := t.TempDir()
	s, err := NewStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	if err := s.PutEnvelope(context.Background(), BlindEnvelope{SenderPubKey: []byte("sender-1"),
		EnvelopeID: "live", ProtocolID: "/p", RecipientPubKey: []byte("r"), Ciphertext: []byte("c"),
		ExpireAt: now.Add(time.Hour).Unix(),
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.PutEnvelope(context.Background(), BlindEnvelope{SenderPubKey: []byte("sender-1"),
		EnvelopeID: "expired", ProtocolID: "/p", RecipientPubKey: []byte("r"), Ciphertext: []byte("c"),
		ExpireAt: now.Add(-time.Hour).Unix(),
	}); !errors.Is(err, ErrExpired) {
		t.Fatalf("expected expiry on put, got %v", err)
	}
	s2, err := NewStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	got, err := s2.PullEnvelopes(context.Background(), "/p", []byte("r"), "", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].EnvelopeID != "live" {
		t.Fatalf("reloaded = %+v", got)
	}
}

func TestStoreDoesNotInspectPayloadType(t *testing.T) {
	s, _ := NewStore("")
	for i, payload := range [][]byte{{1, 2, 3}, []byte("not a known chat struct"), []byte{}} {
		env := BlindEnvelope{SenderPubKey: []byte("sender-1"), EnvelopeID: "id" + string(rune('a'+i)), ProtocolID: "/arbitrary/proto", RecipientPubKey: []byte("r"), Ciphertext: payload}
		err := s.PutEnvelope(context.Background(), env)
		if len(payload) == 0 {
			if !errors.Is(err, ErrInvalid) {
				t.Fatalf("expected empty ciphertext rejection, got %v", err)
			}
			continue
		}
		if err != nil {
			t.Fatalf("opaque payload %d rejected: %v", i, err)
		}
	}
}

type fakeReplicaTransport struct {
	got map[string][]BlindEnvelope
}

func (f *fakeReplicaTransport) PutReplica(_ context.Context, peerID string, env BlindEnvelope) error {
	f.got[peerID] = append(f.got[peerID], env)
	return nil
}

func TestReplicatorDeterministicAndReplicates(t *testing.T) {
	peers := []string{"a", "b", "c", "d"}
	first := SelectReplicas("envelope-1", peers, 2)
	second := SelectReplicas("envelope-1", peers, 2)
	if len(first) != 2 || len(second) != 2 || first[0] != second[0] || first[1] != second[1] {
		t.Fatalf("non-deterministic replicas: %v vs %v", first, second)
	}
	store, _ := NewStore("")
	ft := &fakeReplicaTransport{got: make(map[string][]BlindEnvelope)}
	r := NewReplicator(store, peers, 2, ft)
	env := BlindEnvelope{SenderPubKey: []byte("sender-1"), EnvelopeID: "envelope-1", ProtocolID: "/p", RecipientPubKey: []byte("r"), Ciphertext: []byte("c")}
	if err := r.Put(context.Background(), env); err != nil {
		t.Fatal(err)
	}
	if len(ft.got) != 2 {
		t.Fatalf("replicated to %d peers: %v", len(ft.got), ft.got)
	}
	for peer, envs := range ft.got {
		if len(envs) != 1 || !bytes.Equal(envs[0].Ciphertext, []byte("c")) {
			t.Fatalf("peer %s got %+v", peer, envs)
		}
	}
}

func TestMailboxIndexAndEnvelopeIsolation(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	s, err := NewStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	s.maxPerRecipient = 2
	e := BlindEnvelope{SenderPubKey: []byte("sender-1"), EnvelopeID: "first", ProtocolID: "/one", RecipientPubKey: []byte("recipient"), Ciphertext: []byte("original")}
	if err := s.PutEnvelope(ctx, e); err != nil {
		t.Fatal(err)
	}
	e.RecipientPubKey[0] = 'X'
	e.Ciphertext[0] = 'X'
	e = BlindEnvelope{SenderPubKey: []byte("sender-1"), EnvelopeID: "second", ProtocolID: "/two", RecipientPubKey: []byte("recipient"), Ciphertext: []byte("another")}
	if err := s.PutEnvelope(ctx, e); err != nil {
		t.Fatal(err)
	}
	e.EnvelopeID = "third"
	if err := s.PutEnvelope(ctx, e); err == nil {
		t.Fatal("recipient limit should span protocols")
	}
	batch, err := s.PullEnvelopes(ctx, "/one", []byte("recipient"), "", int(^uint(0)>>1))
	if err != nil || len(batch) != 1 || string(batch[0].Ciphertext) != "original" {
		t.Fatalf("pull: %+v: %v", batch, err)
	}
	batch[0].Ciphertext[0] = 'X'
	again, err := s.PullEnvelopes(ctx, "/one", []byte("recipient"), "", 1)
	if err != nil || len(again) != 1 || string(again[0].Ciphertext) != "original" {
		t.Fatalf("pull alias: %+v: %v", again, err)
	}
	s, err = NewStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	s.maxPerRecipient = 2
	if err := s.AckEnvelope(ctx, "first"); err != nil {
		t.Fatal(err)
	}
	if err := s.PutEnvelope(ctx, e); err != nil {
		t.Fatal(err)
	}
	batch, err = s.PullEnvelopes(ctx, "/two", []byte("recipient"), "second", int(^uint(0)>>1))
	if err != nil || len(batch) != 1 || batch[0].EnvelopeID != "third" {
		t.Fatalf("reopened pull: %+v: %v", batch, err)
	}
}
