package im

import (
	"bytes"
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
