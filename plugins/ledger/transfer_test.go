package ledger

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"testing"
	"time"
)

func TestContributionTransferSignVerify(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubB64 := base64.RawURLEncoding.EncodeToString(pub)
	privB64 := base64.RawURLEncoding.EncodeToString(priv)
	recipientPub, recipientPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	recipientPubB64 := base64.RawURLEncoding.EncodeToString(recipientPub)
	recipientPrivB64 := base64.RawURLEncoding.EncodeToString(recipientPriv)
	now := time.Now().Unix()
	tr := ContributionTransfer{
		Version: 1, TransferID: "tx-1", FromPub: pubB64, ToPub: recipientPubB64,
		AmountCents: 100, Timestamp: now,
	}
	sig, err := SignBytesB64(privB64, CanonicalTransferBytes(tr))
	if err != nil {
		t.Fatal(err)
	}
	tr.SigB64 = sig
	if err := tr.Verify(); err != nil {
		t.Fatalf("verify transfer: %v", err)
	}
	tampered := tr
	tampered.AmountCents = 200
	if err := tampered.Verify(); err == nil {
		t.Fatal("tampered transfer accepted")
	}
	// Version must be covered by XFR2 canonical bytes.
	v2 := tr
	v2.Version = 2
	if bytes.Equal(CanonicalTransferBytes(tr), CanonicalTransferBytes(v2)) {
		t.Fatal("XFR2 canonical bytes must cover Version")
	}
	if err := v2.Verify(); err == nil {
		t.Fatal("version=2 transfer accepted")
	}
	ack := ContributionTransferAck{
		TransferID: tr.TransferID, FromPub: tr.FromPub, ToPub: tr.ToPub,
		AmountCents: tr.AmountCents, TransferTimestamp: tr.Timestamp, Timestamp: now + 1,
	}
	ackSig, err := SignBytesB64(recipientPrivB64, CanonicalAckBytes(ack))
	if err != nil {
		t.Fatal(err)
	}
	ack.SigB64 = ackSig
	if err := ack.VerifyForTransferAt(tr, now+1); err != nil {
		t.Fatalf("verify ack: %v", err)
	}
	if err := ack.VerifyAt("other", now+1); err == nil {
		t.Fatal("ack accepted for wrong recipient")
	}
}

// Ported from audit PoC TestAckReplayForeverValid (inverted assertions).
func TestAckFreshnessAndTransferTimestampBinding(t *testing.T) {
	fromPubRaw, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	toPubRaw, toPrivRaw, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	fromPub := base64.RawURLEncoding.EncodeToString(fromPubRaw)
	toPub := base64.RawURLEncoding.EncodeToString(toPubRaw)
	toPriv := base64.RawURLEncoding.EncodeToString(toPrivRaw)
	now := time.Now().Unix()

	signAck := func(a ContributionTransferAck) ContributionTransferAck {
		t.Helper()
		sig, err := SignBytesB64(toPriv, CanonicalAckBytes(a))
		if err != nil {
			t.Fatal(err)
		}
		a.SigB64 = sig
		return a
	}

	// Ancient ack (10 years old) must be rejected.
	oldTS := time.Now().AddDate(-10, 0, 0).Unix()
	ancient := signAck(ContributionTransferAck{
		TransferID: "tx-old", FromPub: fromPub, ToPub: toPub,
		AmountCents: 100, TransferTimestamp: oldTS, Timestamp: oldTS,
	})
	if err := ancient.Verify(toPub); err == nil {
		t.Fatal("ancient ack (10y old) must be rejected")
	}

	// Missing transfer_ts must be rejected.
	noTransferTS := signAck(ContributionTransferAck{
		TransferID: "tx-no-ts", FromPub: fromPub, ToPub: toPub,
		AmountCents: 100, Timestamp: now,
	})
	if err := noTransferTS.VerifyAt(toPub, now); err == nil {
		t.Fatal("ack without transfer_ts must be rejected")
	}

	// Canonical XAK2 payload binds transfer_ts.
	ack1 := ContributionTransferAck{TransferID: "x", FromPub: fromPub, ToPub: toPub, AmountCents: 5, TransferTimestamp: now - 10, Timestamp: now}
	ack2 := ContributionTransferAck{TransferID: "x", FromPub: fromPub, ToPub: toPub, AmountCents: 5, TransferTimestamp: now - 20, Timestamp: now}
	if bytes.Equal(CanonicalAckBytes(ack1), CanonicalAckBytes(ack2)) {
		t.Fatal("XAK2 payload must bind transfer_ts")
	}

	// Ack bound to a different transfer timestamp must fail VerifyForTransfer.
	ack1 = signAck(ack1)
	tr := ContributionTransfer{
		Version: 1, TransferID: "x", FromPub: fromPub, ToPub: toPub,
		AmountCents: 5, Timestamp: now - 20,
	}
	if err := ack1.VerifyForTransferAt(tr, now); err == nil {
		t.Fatal("ack with mismatched transfer_ts must fail VerifyForTransfer")
	}

	// Ack timestamp outside skew relative to transfer_ts must fail.
	drifted := signAck(ContributionTransferAck{
		TransferID: "tx-drift", FromPub: fromPub, ToPub: toPub,
		AmountCents: 5, TransferTimestamp: now - ContributionTransferSkew - 1, Timestamp: now,
	})
	if err := drifted.VerifyAt(toPub, now); err == nil {
		t.Fatal("ack with transfer_ts drift beyond skew must fail")
	}
}
