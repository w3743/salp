//go:build auditpoc

// PoC: SlotStore (the network-exposed blind mailbox relay) findings.
//
//  1. No authorization beyond slot-ID knowledge: ANY peer that opens the slot
//     RPC can Put/Pull any slot; Put never checks sender or recipient identity.
//  2. Garbage envelopes are never ackable by anyone but the token holder (ack
//     needs the token sealed inside the ciphertext), so stuffed slots keep
//     capacity until coarse expiry (up to 7 days).
//  3. Capacity: 128/slot (SlotMaxPage=32 per pull), expired entries evicted on
//     open/put/pull access.
package blindmailboxpoc

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/w3743/salp/pkg/mailbox"
)

func slotEnvelope(slot, id string, ct []byte, token []byte, expire int64) mailbox.SlotEnvelope {
	h := sha256.Sum256(token)
	return mailbox.SlotEnvelope{
		SlotID: slot, EnvelopeID: id, Ciphertext: ct,
		AckTokenHash:   hex.EncodeToString(h[:]),
		CoarseExpireAt: expire,
	}
}

func TestSlotStoreStrangerCanPutAndPull(t *testing.T) {
	dir := t.TempDir()
	s, err := mailbox.OpenSlotStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	slot := strings.Repeat("b", 64)
	tomorrow := (time.Now().Unix()/86400 + 1) * 86400

	// Recipient's real envelope (ack token known only to the recipient).
	realToken := bytes.Repeat([]byte{1}, 32)
	realID := strings.Repeat("a", 32)
	real := slotEnvelope(slot, realID, bytes.Repeat([]byte{2}, 4096), realToken, tomorrow)
	if err := s.Put(ctx, real); err != nil {
		t.Fatal(err)
	}

	// A stranger (any admitted peer knowing the slot ID) stuffs the slot with
	// 126 garbage envelopes; IDs sort before the real one ("0..." < "a...").
	// Per-slot cap is 128 including the recipient's own envelope.
	strangerToken := bytes.Repeat([]byte{3}, 32)
	for i := range 126 {
		var b [16]byte
		b[0] = byte(i)
		id := hex.EncodeToString(b[:])
		g := slotEnvelope(slot, id, bytes.Repeat([]byte{9}, 4096), strangerToken, tomorrow)
		if err := s.Put(ctx, g); err != nil {
			t.Fatalf("stranger put %d: %v", i, err)
		}
	}
	// 128th fills the per-slot cap; 129th is rejected.
	if err := s.Put(ctx, slotEnvelope(slot, strings.Repeat("c", 32), bytes.Repeat([]byte{9}, 4096), strangerToken, tomorrow)); err != nil {
		t.Fatalf("128th: %v", err)
	}
	if err := s.Put(ctx, slotEnvelope(slot, strings.Repeat("d", 32), bytes.Repeat([]byte{9}, 4096), strangerToken, tomorrow)); !errors.Is(err, mailbox.ErrSlotCapacity) {
		t.Fatalf("129th should hit slot capacity, got %v", err)
	}

	// The stranger pulls the recipient's envelope too (no recipient filter):
	// page through everything (limit <= 32 per call).
	var rows []mailbox.SlotEnvelope
	cursor := ""
	for page := 0; page < 10; page++ {
		got, err := s.Pull(ctx, slot, cursor, 32)
		if err != nil {
			t.Fatalf("pull page %d: %v", page, err)
		}
		if len(got) == 0 {
			break
		}
		rows = append(rows, got...)
		cursor = got[len(got)-1].EnvelopeID
	}
	if len(rows) != 128 {
		t.Fatalf("stranger saw %d rows, want 128", len(rows))
	}
	found := false
	for _, r := range rows {
		if r.EnvelopeID == realID {
			found = true
		}
	}
	if !found {
		t.Fatal("real envelope missing from stranger's pull")
	}
	// Stranger cannot ack the real envelope without its token...
	if err := s.Ack(ctx, slot, realID, bytes.Repeat([]byte{4}, 32)); !errors.Is(err, mailbox.ErrAckDenied) {
		t.Fatalf("wrong token should be denied, got %v", err)
	}
	// ...but CAN ack the garbage it injected (it chose those tokens):
	var gb [16]byte
	gb[0] = 5 // matches the stuffed envelope with b[0]==5
	garbageID := hex.EncodeToString(gb[:])
	if err := s.Ack(ctx, slot, garbageID, strangerToken); err != nil {
		t.Fatalf("stranger ack of own garbage: %v", err)
	}
	total := 0
	cursor = ""
	for page := 0; page < 10; page++ {
		got, err := s.Pull(ctx, slot, cursor, 32)
		if err != nil {
			t.Fatal(err)
		}
		if len(got) == 0 {
			break
		}
		total += len(got)
		cursor = got[len(got)-1].EnvelopeID
	}
	if total != 127 {
		t.Fatalf("after garbage ack: %d rows, want 127", total)
	}
}

func TestSlotStoreExpiredEntriesEvictedOnOpen(t *testing.T) {
	dir := t.TempDir()
	slot := strings.Repeat("e", 64)
	id := strings.Repeat("f", 32)
	yesterday := (time.Now().Unix()/86400 - 1) * 86400
	token := bytes.Repeat([]byte{5}, 32)
	h := sha256.Sum256(token)
	e := mailbox.SlotEnvelope{
		SlotID: slot, EnvelopeID: id,
		Ciphertext:     bytes.Repeat([]byte{6}, 4096),
		AckTokenHash:   hex.EncodeToString(h[:]),
		CoarseExpireAt: yesterday, // already expired
	}
	raw, _ := json.Marshal(e)
	name := e.SlotID + "-" + e.EnvelopeID + ".msg"
	if err := os.WriteFile(filepath.Join(dir, name), raw, 0600); err != nil {
		t.Fatal(err)
	}
	s, err := mailbox.OpenSlotStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, name)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expired envelope not evicted on open: %v", err)
	}
	rows, err := s.Pull(context.Background(), slot, "", 10)
	if err != nil || len(rows) != 0 {
		t.Fatalf("expired envelope visible: %v %v", rows, err)
	}
}
