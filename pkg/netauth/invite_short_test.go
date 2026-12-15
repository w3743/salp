package netauth

import (
	"strings"
	"testing"
)

func TestEncodeDecodeJoinInviteShort(t *testing.T) {
	inv := JoinInvite{
		InviteID: "00112233445566778899aabb",
		Token:    "00112233445566778899aabbccddeeff0011223344556677",
	}
	code, err := EncodeJoinInviteShort(inv)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(code, JoinInviteShortPrefix) {
		t.Fatalf("unexpected short code prefix: %s", code)
	}
	if len(code) > 80 {
		t.Fatalf("short invite too long: %d", len(code))
	}
	id, token, err := DecodeJoinInviteShort(code)
	if err != nil {
		t.Fatal(err)
	}
	if id != inv.InviteID || token != inv.Token {
		t.Fatalf("roundtrip mismatch: id=%s token=%s", id, token)
	}
}

func TestDecodeJoinInviteShortRejectsMalformed(t *testing.T) {
	for _, bad := range []string{"", "INV3:abc", "INV4:", "INV4:abc", "INV4:.abc", "INV4:abc.", "INV4:@@@.@@@"} {
		if _, _, err := DecodeJoinInviteShort(bad); err == nil {
			t.Fatalf("expected malformed short invite rejected: %q", bad)
		}
	}
}
