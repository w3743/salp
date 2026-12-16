package im

import (
	"bytes"
	"github.com/w3743/salp/pkg/identity"
	"testing"
)

func TestOfflineSealing(t *testing.T) {
	fresh := func() *identity.NodeIdentity {
		n, err := identity.GenerateNodeIdentity()
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	a, b, other := fresh(), fresh(), fresh()
	contact, err := OfflineContactFromIdentity(b)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := a.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	ctx := OfflineContext{"id", "slot", 123}
	for _, n := range []int{0, OfflineSmallBucket - offlineOverhead, OfflineSmallBucket - offlineOverhead + 1, OfflineMaxBodySize} {
		message := bytes.Repeat([]byte{0x76}, n)
		box, err := SealOffline(a, contact, ctx, message)
		if err != nil {
			t.Fatal(err)
		}
		expected := OfflineSmallBucket
		if n+offlineOverhead > expected {
			expected = OfflineLargeBucket
		}
		if len(box) != expected {
			t.Fatalf("bucket: %d", len(box))
		}
		p, msg, err := OpenOffline(b, ctx, box)
		if err != nil || !p.Equal(pub) || !bytes.Equal(msg, message) {
			t.Fatalf("failed valid roundtrip: %v", err)
		}
		repeat, err := SealOffline(a, contact, ctx, message)
		if err != nil || bytes.Equal(box, repeat) {
			t.Fatal("encryption must be randomized")
		}
		if _, _, err = OpenOffline(other, ctx, box); err == nil {
			t.Fatal("accepted another recipient")
		}
		for _, changed := range []OfflineContext{{"different", "slot", 123}, {"id", "different", 123}, {"id", "slot", 124}} {
			if _, _, err = OpenOffline(b, changed, box); err == nil {
				t.Fatal("accepted modified context")
			}
		}
		for _, i := range []int{0, offlineHeaderSize - 1, offlineHeaderSize, len(box) - 1} {
			mutated := bytes.Clone(box)
			mutated[i] ^= 1
			if _, _, err = OpenOffline(b, ctx, mutated); err == nil {
				t.Fatal("accepted damaged box")
			}
		}
	}
	if _, err = SealOffline(a, contact, ctx, make([]byte, OfflineMaxBodySize+1)); err == nil {
		t.Fatal("accepted oversize message")
	}
	broken := contact
	broken.X25519PublicKey = make([]byte, 32)
	if err = broken.Validate(); err == nil {
		t.Fatal("accepted low-order X25519")
	}
	if _, _, err = OpenOffline(b, ctx, make([]byte, OfflineLargeBucket-1)); err == nil {
		t.Fatal("accepted malformed size")
	}
}
