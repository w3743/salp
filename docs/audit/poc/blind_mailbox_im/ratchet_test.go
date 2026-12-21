//go:build auditpoc

// PoC: IM Double Ratchet findings.
//
//  1. Skipped-message-key handling for out-of-order delivery works (correct).
//  2. A garbage frame with a NEW DH sender key and N beyond the 64-key skip
//     limit is rejected — but only AFTER the receiver already performed the
//     DH ratchet step, so the session is permanently desynchronized: every
//     subsequent legitimate message fails until the session is re-init'd.
//     (Immune in the offline path: each sealed message re-inits the ratchet.)
package blindmailboxpoc

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/json"
	"testing"

	"github.com/w3743/salp/plugins/im"
)

func newPair(t *testing.T) (*im.Service, *im.Service, []byte, *ecdh.PrivateKey) {
	t.Helper()
	alice := im.NewService(nil)
	bob := im.NewService(nil)
	shared := make([]byte, 32)
	if _, err := rand.Read(shared); err != nil {
		t.Fatal(err)
	}
	bobDH, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := bob.InitRatchetResponder("alice", shared, bobDH); err != nil {
		t.Fatal(err)
	}
	if _, err := alice.InitRatchetInitiator("bob", shared, bobDH.PublicKey()); err != nil {
		t.Fatal(err)
	}
	return alice, bob, shared, bobDH
}

func TestRatchetSkippedKeysOutOfOrder(t *testing.T) {
	alice, bob, _, _ := newPair(t)
	envs := make([]*im.RatchetEnvelope, 3)
	for i := range 3 {
		e, err := alice.EncryptDM("bob", []byte{byte('A' + i)})
		if err != nil {
			t.Fatal(err)
		}
		envs[i] = e
	}
	// Deliver 0, 2, 1 — message 1 must be recovered from skipped keys.
	if pt, err := bob.DecryptDM("alice", envs[0]); err != nil || pt[0] != 'A' {
		t.Fatalf("msg0: %q %v", pt, err)
	}
	if pt, err := bob.DecryptDM("alice", envs[2]); err != nil || pt[0] != 'C' {
		t.Fatalf("msg2 (triggers skip): %q %v", pt, err)
	}
	if pt, err := bob.DecryptDM("alice", envs[1]); err != nil || pt[0] != 'B' {
		t.Fatalf("msg1 (skipped key): %q %v", pt, err)
	}
}

func TestRatchetGarbageDesynchronizesSession(t *testing.T) {
	alice, bob, shared, _ := newPair(t)
	// One legitimate message first.
	e0, err := alice.EncryptDM("bob", []byte("hello"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := bob.DecryptDM("alice", e0); err != nil {
		t.Fatal(err)
	}

	// Attacker (holds the same shared secret as the pair) sends a frame with
	// a FRESH DH key and N beyond the skip limit. Build it by encrypting 1001
	// messages in a throwaway session and keeping the last (N=1000).
	att := im.NewService(nil)
	if _, err := att.InitRatchetInitiator("bob", shared, mustPub(t)); err != nil {
		t.Fatal(err)
	}
	var last *im.RatchetEnvelope
	for range 1001 {
		e, err := att.EncryptDM("bob", []byte("x"))
		if err != nil {
			t.Fatal(err)
		}
		last = e
	}
	if last.Hdr.N != 1000 {
		t.Fatalf("expected N=1000, got %d", last.Hdr.N)
	}
	// Bob rejects it (skip limit) — but his state already ratcheted.
	if _, err := bob.DecryptDM("alice", last); err == nil {
		t.Fatal("garbage should be rejected")
	}
	// Now the legitimate continuation fails: bob ratcheted against the
	// attacker's DH lineage, alice encrypts under her original lineage.
	e1, err := alice.EncryptDM("bob", []byte("still there?"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := bob.DecryptDM("alice", e1); err == nil {
		t.Fatal("expected desynchronized session to fail")
	} else {
		t.Logf("desync confirmed: %v", err)
	}
	// Header fields travel in the clear (DHSender is visible to any observer).
	raw, _ := json.Marshal(last)
	var back map[string]any
	_ = json.Unmarshal(raw, &back)
	hdr := back["h"].(map[string]any)
	if hdr["dh"] == "" || hdr["n"] == nil {
		t.Fatal("header fields missing")
	}
}

func mustPub(t *testing.T) *ecdh.PublicKey {
	t.Helper()
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k.PublicKey()
}
