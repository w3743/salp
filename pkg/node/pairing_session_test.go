package node

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"
	"time"
)

func testEd25519Pub(t *testing.T) ed25519.PublicKey {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub
}

func TestComputePairingSAS(t *testing.T) {
	pubA := testEd25519Pub(t)
	pubB := testEd25519Pub(t)
	pubC := testEd25519Pub(t)
	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		t.Fatal(err)
	}

	sasAB, err := ComputePairingSAS(pubA, pubB, nonce)
	if err != nil {
		t.Fatalf("ComputePairingSAS(A,B): %v", err)
	}
	sasBA, err := ComputePairingSAS(pubB, pubA, nonce)
	if err != nil {
		t.Fatalf("ComputePairingSAS(B,A): %v", err)
	}
	if len(sasAB) != 6 || sasAB != sasBA {
		t.Fatalf("expected symmetric 6-digit SAS, got %q vs %q", sasAB, sasBA)
	}
	sasAC, err := ComputePairingSAS(pubA, pubC, nonce)
	if err != nil {
		t.Fatalf("ComputePairingSAS(A,C): %v", err)
	}
	if sasAC == sasAB {
		t.Fatalf("unexpected SAS collision with different key: %q", sasAC)
	}
	if _, err := ComputePairingSAS(pubA, pubB, []byte("short")); err == nil {
		t.Fatal("expected short nonce to be rejected")
	}
}

func TestPairingSessionManagerLifecycle(t *testing.T) {
	now := time.Unix(1_766_000_000, 0)
	ownerPub := testEd25519Pub(t)
	reqPub1 := testEd25519Pub(t)
	reqPub2 := testEd25519Pub(t)
	reqPub3 := testEd25519Pub(t)
	mgr := NewPairingSessionManager()

	// Create and reject duplicate pending requester.
	s1, err := mgr.Create("peer-1", reqPub1, ownerPub, now)
	if err != nil {
		t.Fatalf("Create s1: %v", err)
	}
	if _, err := mgr.Create("peer-1", reqPub1, ownerPub, now); !errors.Is(err, errPairingDuplicate) {
		t.Fatalf("expected duplicate pending error, got %v", err)
	}
	// Wrong SAS must not approve or transition state.
	if _, err := mgr.Approve(s1.ID, "000000", now); !errors.Is(err, errPairingSASMismatch) && s1.SAS != "000000" {
		t.Fatalf("expected SAS mismatch error, got %v", err)
	}
	// Correct SAS approves once; replay fails.
	approved, err := mgr.Approve(s1.ID, s1.SAS, now)
	if err != nil || approved.State != PairingApproved {
		t.Fatalf("Approve s1 failed: state=%s err=%v", approved.State, err)
	}
	if _, err := mgr.Approve(s1.ID, s1.SAS, now); !errors.Is(err, errPairingNotPending) {
		t.Fatalf("expected replay approve to fail, got %v", err)
	}
	if _, err := mgr.Reject(s1.ID, now); !errors.Is(err, errPairingNotPending) {
		t.Fatalf("expected reject after approve to fail, got %v", err)
	}

	// Reject path.
	s2, err := mgr.Create("peer-2", reqPub2, ownerPub, now)
	if err != nil {
		t.Fatalf("Create s2: %v", err)
	}
	rej, err := mgr.Reject(s2.ID, now)
	if err != nil || rej.State != PairingRejected {
		t.Fatalf("Reject s2 failed: state=%s err=%v", rej.State, err)
	}
	if _, err := mgr.Approve(s2.ID, s2.SAS, now); !errors.Is(err, errPairingNotPending) {
		t.Fatalf("expected approve after reject to fail, got %v", err)
	}

	// Cancel path.
	s3, err := mgr.Create("peer-3", reqPub3, ownerPub, now)
	if err != nil {
		t.Fatalf("Create s3: %v", err)
	}
	can, err := mgr.Cancel(s3.ID, now)
	if err != nil || can.State != PairingCancelled {
		t.Fatalf("Cancel s3 failed: state=%s err=%v", can.State, err)
	}

	// Expiry path.
	s4, err := mgr.Create("peer-1", reqPub1, ownerPub, now)
	if err != nil {
		t.Fatalf("Create s4 after s1 terminal: %v", err)
	}
	afterTTL := now.Add(pairingSessionTTL)
	if _, err := mgr.Approve(s4.ID, s4.SAS, afterTTL); !errors.Is(err, errPairingExpired) {
		t.Fatalf("expected expired error, got %v", err)
	}
	got, ok := mgr.Get(s4.ID, afterTTL)
	if !ok || got.State != PairingExpired {
		t.Fatalf("expected expired session state, ok=%v state=%s", ok, got.State)
	}

	// Cleanup evicts terminal sessions after one additional TTL.
	if removed := mgr.CleanupExpired(afterTTL.Add(pairingSessionTTL + time.Second)); removed == 0 {
		t.Fatal("expected CleanupExpired to evict old sessions")
	}
	if _, ok := mgr.Get(s1.ID, afterTTL.Add(pairingSessionTTL+time.Second)); ok {
		t.Fatal("expected old terminal session to be evicted")
	}
}
