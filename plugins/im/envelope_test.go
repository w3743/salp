package im

import "testing"

func TestBuildEnvelope(t *testing.T) {
	env, err := BuildEnvelope("e1", ProtocolIM, []byte("r"), []byte("s"), []byte("c"), 123)
	if err != nil || env.EnvelopeID != "e1" || string(env.Ciphertext) != "c" {
		t.Fatalf("build envelope: %+v err=%v", env, err)
	}
	if _, err := BuildEnvelope("e1", "/salp/official/drive/1.0", []byte("r"), nil, []byte("c"), 0); err == nil {
		t.Fatal("non-IM protocol accepted")
	}
}
