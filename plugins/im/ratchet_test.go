package im

import (
	"bytes"
	"testing"
)

func TestRatchetKDFAndHeaderCanonical(t *testing.T) {
	rk := bytes.Repeat([]byte{0x01}, 32)
	newRK, ck, err := KdfRoot(rk, []byte("dh-output"))
	if err != nil || len(newRK) != 32 || len(ck) != 32 {
		t.Fatalf("kdf root: len=%d/%d err=%v", len(newRK), len(ck), err)
	}
	if bytes.Equal(newRK, rk) {
		t.Fatal("root key did not change")
	}
	next, mk := KdfChain(ck)
	if len(next) != 32 || len(mk) != 32 || bytes.Equal(next, ck) {
		t.Fatal("chain key step invalid")
	}
	h := RatchetHeader{V: 3, DHSender: "dh", PN: 1, N: 2, InitKEM: "kem", InitDH: "idh"}
	raw := CanonicalHeaderBytes(h)
	if !bytes.HasPrefix(raw, []byte("DRHDR3")) {
		t.Fatalf("canonical prefix = %q", raw[:6])
	}
	h2 := h
	h2.N = 3
	if bytes.Equal(raw, CanonicalHeaderBytes(h2)) {
		t.Fatal("canonical header did not bind N")
	}
}
