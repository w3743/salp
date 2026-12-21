//go:build auditpoc

package kvscopecheck

import (
	"testing"

	"github.com/w3743/salp/pkg/pluginhost"
	"github.com/w3743/salp/pkg/pluginhost/pb"
)

// TestNumericKvScopeDenied shows that a kv:rw grant whose only scope is a
// numeric byte quota (the documented quota form) fails Authorize for the
// auto-prefixed key, so the plugin cannot use KV at all with that grant.
func TestNumericKvScopeDenied(t *testing.T) {
	g := pluginhost.NewCapabilityGuard()
	if err := g.Grant("site", []*pb.Capability{{Type: "kv:rw", Scope: "1048576"}}); err != nil {
		t.Fatal(err)
	}
	// LocalCoreHost.checkKV authorizes with "<pluginID>:<key>".
	err := g.Authorize("site", "kv:rw", "site:counter")
	t.Logf("numeric-scope Authorize(site:counter) err = %v", err)
	if err == nil {
		t.Errorf("expected denial for numeric-only kv:rw scope, got nil")
	}
	// Consume would accept it if reached:
	if err := g.Consume("site", "kv:rw", 100); err != nil {
		t.Logf("Consume err = %v", err)
	} else {
		t.Logf("Consume(100) accepted under numeric scope")
	}
}

func TestStarAndPrefixScopes(t *testing.T) {
	g := pluginhost.NewCapabilityGuard()
	_ = g.Grant("site", []*pb.Capability{{Type: "kv:rw", Scope: "site:*"}})
	if err := g.Authorize("site", "kv:rw", "site:anything"); err != nil {
		t.Errorf("site:* should cover site:anything: %v", err)
	}
	// Sibling confusion: scope "site:*" must NOT cover another plugin's keys,
	// and scope "ab*" covers "abc..." (string prefix, not path segment).
	_ = g.Grant("other", []*pb.Capability{{Type: "kv:rw", Scope: "ab*"}})
	if err := g.Authorize("other", "kv:rw", "abcdef:x"); err != nil {
		t.Errorf("ab* wildcard should match abcdef: %v", err)
	}
	if err := g.Authorize("other", "kv:rw", "a:x"); err == nil {
		t.Errorf("ab* should not match a:x")
	}
}

// TestVerifyPeerNilTrustAlwaysTrue pins the always-true VerifyPeer behavior
// when the host has no trust store wired (the WASM StartPlugin path never
// sets LocalCoreHost.Trust).
func TestVerifyPeerNilTrustAlwaysTrue(t *testing.T) {
	g := pluginhost.NewCapabilityGuard()
	h := pluginhost.NewLocalCoreHost("site", pb.TrustTier_TRUST_TIER_COMMUNITY, make([]byte, 32), g)
	// Trust deliberately nil (as manager.StartPlugin leaves it).
	ok, err := h.VerifyPeer(t.Context(), "deadbeefdeadbeef", nil)
	if err != nil || !ok {
		t.Errorf("expected (true, nil) with nil trust, got (%v, %v)", ok, err)
	}
}
