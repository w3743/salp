package im

import (
	"crypto/ecdh"
	"crypto/rand"
	"testing"
)

func TestDMContinuesAfterDuplicate(t *testing.T) {
	alice := NewService(nil)
	bob := NewService(nil)

	shared := make([]byte, 32)
	_, _ = rand.Read(shared)
	bobDH, _ := ecdh.X25519().GenerateKey(rand.Reader)
	if err := bob.InitRatchetResponder("alice", shared, bobDH); err != nil {
		t.Fatal(err)
	}
	if _, err := alice.InitRatchetInitiator("bob", shared, bobDH.PublicKey()); err != nil {
		t.Fatal(err)
	}

	// First message succeeds.
	env1, err := alice.EncryptDM("bob", []byte("first"))
	if err != nil {
		t.Fatal(err)
	}
	pt1, err := bob.DecryptDM("alice", env1)
	if err != nil {
		t.Fatal(err)
	}
	if string(pt1) != "first" {
		t.Fatalf("first: got %q", pt1)
	}

	// Duplicate of the same envelope returns error.
	if _, err := bob.DecryptDM("alice", env1); err == nil {
		t.Fatal("duplicate should return error")
	}

	// Second new message succeeds and plaintext matches.
	env2, err := alice.EncryptDM("bob", []byte("second"))
	if err != nil {
		t.Fatal(err)
	}
	pt2, err := bob.DecryptDM("alice", env2)
	if err != nil {
		t.Fatal(err)
	}
	if string(pt2) != "second" {
		t.Fatalf("second: got %q", pt2)
	}
}
