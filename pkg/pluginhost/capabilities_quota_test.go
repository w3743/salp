package pluginhost

import (
	"bytes"
	"context"
	"testing"

	"github.com/w3743/salp/pkg/pluginhost/pb"
)

func TestNumericQuotaGrantUsableAndCapped(t *testing.T) {
	g := NewCapabilityGuard()
	if err := g.Grant("p", []*pb.Capability{{Type: CapKVRW, Scope: "64"}}); err != nil {
		t.Fatalf("Grant: %v", err)
	}
	// Numeric grant doubles as access (quota-only grants stay usable).
	if err := g.Authorize("p", CapKVRW, "any-key"); err != nil {
		t.Fatalf("numeric grant access denied: %v", err)
	}
	if q := g.NumericQuota("p", CapKVRW); q != 64 {
		t.Fatalf("NumericQuota = %d, want 64", q)
	}
	if q := g.NumericQuota("other", CapKVRW); q != -1 {
		t.Fatalf("NumericQuota without grant = %d, want -1", q)
	}
	if err := g.Consume("p", CapKVRW, 64); err != nil {
		t.Fatalf("first charge denied: %v", err)
	}
	if err := g.Consume("p", CapKVRW, 1); err == nil {
		t.Fatal("charge beyond numeric quota accepted")
	}
	// Host-level enforcement with a quota-only grant (KVQuotaBytes unset):
	// the guard charge must fire independently of the host quota field.
	g3 := NewCapabilityGuard()
	if err := g3.Grant("p3", []*pb.Capability{{Type: CapKVRW, Scope: "64"}}); err != nil {
		t.Fatalf("Grant p3: %v", err)
	}
	h := NewLocalCoreHost("p3", pb.TrustTier_TRUST_TIER_OFFICIAL, []byte("pub"), g3)
	ctx := context.Background()
	if err := h.KVPut(ctx, "k1", bytes.Repeat([]byte("a"), 40)); err != nil {
		t.Fatalf("quota-only put denied: %v", err)
	}
	if err := h.KVPut(ctx, "k2", bytes.Repeat([]byte("b"), 30)); err == nil {
		t.Fatal("put beyond numeric quota accepted")
	}
	// Host quota field alone enforces without any numeric grant.
	g2 := NewCapabilityGuard()
	if err := g2.Grant("q", []*pb.Capability{{Type: CapKVRW, Scope: "*"}}); err != nil {
		t.Fatalf("Grant q: %v", err)
	}
	h2 := NewLocalCoreHost("q", pb.TrustTier_TRUST_TIER_OFFICIAL, []byte("pub"), g2)
	h2.KVQuotaBytes = 100
	if err := h2.KVPut(ctx, "k1", bytes.Repeat([]byte("a"), 101)); err == nil {
		t.Fatal("put beyond host quota accepted")
	}
}
