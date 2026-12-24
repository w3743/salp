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

// SALP-L35: the UI responder ownership, scope and body-cap gates.
func TestUIResponderOwnershipScopeAndBodyCap(t *testing.T) {
	g := NewCapabilityGuard()
	if err := g.Grant("p1", []*pb.Capability{{Type: CapUIMount, Scope: "/ui"}}); err != nil {
		t.Fatal(err)
	}
	m := &Manager{guard: g, uiRequests: make(map[uint32]uiRequestRecord)}
	var gotID uint32
	var gotPlugin string
	ui := func(ctx context.Context, requestID uint32, pluginID string, status int, body []byte) error {
		gotID, gotPlugin = requestID, pluginID
		return nil
	}
	if err := m.RecordUIRequest("p1", 7, "/ui/dialog"); err != nil {
		t.Fatal(err)
	}
	// The issuing plugin answers its own request.
	if err := m.serveUIRequest(context.Background(), 7, "p1", 200, []byte("ok"), ui); err != nil {
		t.Fatalf("own request: %v", err)
	}
	if gotID != 7 || gotPlugin != "p1" {
		t.Fatalf("responder saw (%d,%s)", gotID, gotPlugin)
	}
	// A foreign plugin cannot answer it.
	if err := m.serveUIRequest(context.Background(), 7, "p2", 200, []byte("ok"), ui); err == nil {
		t.Fatal("foreign plugin answered another plugin's request")
	}
	// An unrecorded request id is refused.
	if err := m.serveUIRequest(context.Background(), 8, "p1", 200, []byte("ok"), ui); err == nil {
		t.Fatal("unknown request id accepted")
	}
	// A recorded scope inside the granted "/ui" subtree passes the M15
	// segment-boundary rule...
	if err := m.RecordUIRequest("p1", 9, "/ui/other/deep"); err != nil {
		t.Fatal(err)
	}
	if err := m.serveUIRequest(context.Background(), 9, "p1", 200, []byte("ok"), ui); err != nil {
		t.Fatalf("in-subtree scope denied: %v", err)
	}
	// ...while a scope outside the grant is denied.
	if err := m.RecordUIRequest("p1", 10, "/voice/deep"); err != nil {
		t.Fatal(err)
	}
	if err := m.serveUIRequest(context.Background(), 10, "p1", 200, []byte("ok"), ui); err == nil {
		t.Fatal("out-of-grant scope accepted")
	}
	// The body cap is independent of the host read limit.
	big := make([]byte, UIResponseBodyMax+1)
	if err := m.serveUIRequest(context.Background(), 7, "p1", 200, big, ui); err == nil {
		t.Fatal("oversized body accepted")
	}
}

type fakeCASStore struct {
	puts int
}

func (f *fakeCASStore) Put(data []byte) (string, error) {
	f.puts++
	return "hash-" + string(data), nil
}

func TestI12ListenAndCASCapabilityEnforcement(t *testing.T) {
	g := NewCapabilityGuard()
	m := &Manager{guard: g, uiRequests: make(map[uint32]uiRequestRecord), casStore: &fakeCASStore{}}
	// cas:rw gate on CASPut.
	if _, err := m.CASPut("p1", []byte("data")); err == nil {
		t.Fatal("CASPut without cas:rw accepted")
	}
	if err := g.Grant("p1", []*pb.Capability{{Type: CapCASRW, Scope: "3a6eb0790f39ac87c94f3856b2dd2c5d110e6811602261a9a923d3bb23adc8b7"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.CASPut("p1", []byte("data")); err != nil {
		t.Fatalf("CASPut with scope-mismatched grant: %v", err)
	}
	// net:listen gate on protocol registration is exercised through the
	// guard directly: an ungranted listen surface is refused.
	if err := g.Authorize("p1", CapNetListen, "/pub/x/1.0"); err == nil {
		t.Fatal("net:listen authorized without grant")
	}
	if err := g.Grant("p1", []*pb.Capability{{Type: CapNetListen, Scope: "/pub/x/"}}); err != nil {
		t.Fatal(err)
	}
	if err := g.Authorize("p1", CapNetListen, "/pub/x/1.0"); err != nil {
		t.Fatalf("segment-boundary listen grant: %v", err)
	}
}
