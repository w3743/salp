package voice

import (
	"bytes"
	"testing"
)

func TestVoicePadSealOpen(t *testing.T) {
	audio := []byte("pcm-audio-payload")
	padded, bucket, err := PadCBR("audio/ogg; codecs=opus", audio)
	if err != nil {
		t.Fatalf("pad: %v", err)
	}
	if bucket != VoiceCBRBucketBytes && bucket != VoiceCBRBucketLarge && bucket%VoiceCBRBucketLarge != 0 {
		t.Fatalf("unexpected bucket %d", bucket)
	}
	if len(padded) != bucket {
		t.Fatalf("padded len %d != bucket %d", len(padded), bucket)
	}
	mime, got, err := UnpadCBR(padded)
	if err != nil || mime != "audio/ogg" || !bytes.Equal(got, audio) {
		t.Fatalf("unpad: mime=%q equal=%v err=%v", mime, bytes.Equal(got, audio), err)
	}
	key := bytes.Repeat([]byte{0x42}, 32)
	ct, err := SealPayload(key, "group-1", 1, 2, "sender", 1700000000, padded)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	plain, err := OpenPayload(key, "group-1", 1, 2, "sender", 1700000000, ct)
	if err != nil || !bytes.Equal(plain, padded) {
		t.Fatalf("open: err=%v equal=%v", err, bytes.Equal(plain, padded))
	}
	if _, err := OpenPayload(key, "group-1", 1, 3, "sender", 1700000000, ct); err == nil {
		t.Fatal("AAD mismatch should fail to open")
	}
	if got := SanitizeMimeType("text/plain"); got != "audio/webm" {
		t.Fatalf("sanitize fallback = %q", got)
	}
	if RoleRank("owner") != 3 {
		t.Fatal("unexpected role rank")
	}
}
