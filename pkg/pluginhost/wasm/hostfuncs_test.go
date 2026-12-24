package wasm

import (
	"context"
	"testing"
)

type certVerifyHost struct {
	recordingSiteHost
}

func (h *certVerifyHost) VerifyPeer(_ context.Context, _ string, cert []byte) (bool, error) {
	return string(cert) == "good", nil
}

func TestVerifyPeerCertHostFunc(t *testing.T) {
	dir := writeTempWasip1Module(t, `package main

import "unsafe"

//go:wasmimport salp salp_verify_peer_cert
func verifyPeerCert(peerPtr, peerLen, certPtr, certLen, outPtr, outCap uint32) uint32

//go:wasmimport salp salp_kv_put
func kvPut(keyPtr, keyLen, valPtr, valLen uint32) int32

func strPtr(s string) (uint32, uint32) {
	if len(s) == 0 {
		return 0, 0
	}
	b := []byte(s)
	return uint32(uintptr(unsafe.Pointer(&b[0]))), uint32(len(b))
}

func main() {
	pp, pl := strPtr("peer-x")
	for _, cert := range []string{"good", "bad"} {
		cp, cl := strPtr(cert)
		out := make([]byte, 8)
		op, oc := uint32(uintptr(unsafe.Pointer(&out[0]))), uint32(len(out))
		verifyPeerCert(pp, pl, cp, cl, op, oc)
		kp, kl := strPtr("vp:" + cert)
		vp, vl := strPtr(string(out[:1]))
		kvPut(kp, kl, vp, vl)
	}
}
`)
	b := buildGoWasip1(t, dir)
	eng, err := NewEngine(Config{})
	if err != nil {
		t.Fatal(err)
	}
	h := &certVerifyHost{recordingSiteHost{kv: map[string][]byte{}}}
	if err := eng.Instantiate(context.Background(), "vp-cert", b, h); err != nil {
		t.Fatalf("instantiate: %v", err)
	}
	if got := string(h.kv["vp:good"]); got != "1" {
		t.Fatalf("good cert admission = %q, want 1", got)
	}
	if got := string(h.kv["vp:bad"]); got != "0" {
		t.Fatalf("bad cert admission = %q, want 0", got)
	}
}
