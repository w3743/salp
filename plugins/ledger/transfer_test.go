package ledger

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"testing"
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
	tr := ContributionTransfer{
		Version: 1, TransferID: "tx-1", FromPub: pubB64, ToPub: recipientPubB64,
		AmountCents: 100, Timestamp: 1700000000,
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
	ack := ContributionTransferAck{
		TransferID: tr.TransferID, FromPub: tr.FromPub, ToPub: tr.ToPub,
		AmountCents: tr.AmountCents, Timestamp: 1700000001,
	}
	ackSig, err := SignBytesB64(recipientPrivB64, CanonicalAckBytes(ack))
	if err != nil {
		t.Fatal(err)
	}
	ack.SigB64 = ackSig
	if err := ack.Verify(recipientPubB64); err != nil {
		t.Fatalf("verify ack: %v", err)
	}
	if err := ack.Verify("other"); err == nil {
		t.Fatal("ack accepted for wrong recipient")
	}
}
