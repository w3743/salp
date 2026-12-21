package im

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"testing"
)

func TestGroupPayloadSealOpenAndTruncation(t *testing.T) {
	key := bytes.Repeat([]byte{0x7a}, 32)
	ct, err := SealGroupPayload(key, "group-1", 2, []byte("hello group"))
	if err != nil {
		t.Fatal(err)
	}
	plain, err := OpenGroupPayload(key, "group-1", 2, ct)
	if err != nil || string(plain) != "hello group" {
		t.Fatalf("open: plain=%q err=%v", plain, err)
	}
	if _, err := OpenGroupPayload(key, "group-1", 3, ct); err == nil {
		t.Fatal("epoch mismatch should fail")
	}
	if got := TruncateReason("  reason  "); got != "reason" {
		t.Fatalf("truncate reason = %q", got)
	}
	if got := TruncateMsgPreview("a  b\nc"); got != "a b c" {
		t.Fatalf("msg preview = %q", got)
	}
}

func TestGroupPayloadSignedGRPMSG4(t *testing.T) {
	key := bytes.Repeat([]byte{0x42}, 32)
	alicePub, alicePriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, bobPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	const sentAt int64 = 1700000000
	msg, err := SealGroupPayloadSigned(key, "group-sec", 3, alicePriv, []byte("authenticated msg"), sentAt)
	if err != nil {
		t.Fatalf("SealGroupPayloadSigned: %v", err)
	}
	plain, gotPub, err := OpenGroupPayloadSigned(key, "group-sec", 3, msg)
	if err != nil {
		t.Fatalf("OpenGroupPayloadSigned: %v", err)
	}
	if string(plain) != "authenticated msg" || !gotPub.Equal(alicePub) {
		t.Fatalf("unexpected open result: plain=%q pubMatch=%v", plain, gotPub.Equal(alicePub))
	}

	// Wrong group, epoch, or timestamp must fail.
	if _, _, err := OpenGroupPayloadSigned(key, "other-group", 3, msg); err == nil {
		t.Fatal("expected group mismatch to fail")
	}
	if _, _, err := OpenGroupPayloadSigned(key, "group-sec", 4, msg); err == nil {
		t.Fatal("expected epoch mismatch to fail")
	}
	tamperedTS := msg
	tamperedTS.SentAt = sentAt + 1
	if _, _, err := OpenGroupPayloadSigned(key, "group-sec", 3, tamperedTS); err == nil {
		t.Fatal("expected tampered sent_at to fail")
	}

	// Re-signing Alice's ciphertext with Bob's key must fail GCM AAD binding
	// (AAD binds senderPub).
	bobPub := bobPriv.Public().(ed25519.PublicKey)
	bobPubB64 := encodeB64(bobPub)
	bobSig, err := SignGroupCipher(bobPriv, "group-sec", 3, bobPubB64, msg.Cipher, sentAt)
	if err != nil {
		t.Fatal(err)
	}
	transplanted := msg
	transplanted.SenderPub = bobPubB64
	transplanted.SenderSig = bobSig
	if _, _, err := OpenGroupPayloadSigned(key, "group-sec", 3, transplanted); err == nil {
		t.Fatal("expected sender-transplanted ciphertext to fail AAD check")
	}

	// Unsupported version must fail.
	badVer := msg
	badVer.Version = 3
	if _, _, err := OpenGroupPayloadSigned(key, "group-sec", 3, badVer); err == nil {
		t.Fatal("expected version 3 to fail OpenGroupPayloadSigned")
	}
}
