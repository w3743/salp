package pluginhost

import (
	"testing"

	"github.com/w3743/salp/pkg/pluginhost/pb"
)

func TestCapabilityGuardSegmentBoundaryScopes(t *testing.T) {
	g := NewCapabilityGuard()
	if err := g.Grant("plugin-a", []*pb.Capability{
		{Type: CapNetDial, Scope: "/salp/official/im/"},
		{Type: CapNetListen, Scope: "/pub/3eb1/"},
		{Type: CapMailboxPut, Scope: "/pub/k/echo/0.1.0/echo"},
	}); err != nil {
		t.Fatalf("Grant: %v", err)
	}
	// Segment boundary: sibling path prefix must not authorize.
	if err := g.Authorize("plugin-a", CapNetDial, "/salp/official/im/x"); err != nil {
		t.Fatalf("boundary child denied: %v", err)
	}
	if err := g.Authorize("plugin-a", CapNetDial, "/salp/official/immutable/1.0"); err == nil {
		t.Fatal("sibling prefix scope authorized immutable sibling")
	}
	if err := g.Authorize("plugin-a", CapNetListen, "/pub/3eb1/x"); err != nil {
		t.Fatalf("boundary child denied: %v", err)
	}
	if err := g.Authorize("plugin-a", CapNetListen, "/pub/3eb1bd43/x"); err == nil {
		t.Fatal("sibling prefix scope authorized longer-hash sibling")
	}
	// Exact protocol paths keep working.
	if err := g.Authorize("plugin-a", CapMailboxPut, "/pub/k/echo/0.1.0/echo"); err != nil {
		t.Fatalf("exact protocol scope denied: %v", err)
	}
	// Grant-time validation: path wildcard prefixes must end with a boundary.
	bad := NewCapabilityGuard()
	if err := bad.Grant("plugin-b", []*pb.Capability{
		{Type: CapNetDial, Scope: "/salp/officialx*"},
	}); err == nil {
		t.Fatal("ambiguous path wildcard scope granted")
	}
	good := NewCapabilityGuard()
	if err := good.Grant("plugin-c", []*pb.Capability{
		{Type: CapNetDial, Scope: "/salp/official/*"},
	}); err != nil {
		t.Fatalf("boundary path wildcard denied: %v", err)
	}
	if err := good.Authorize("plugin-c", CapNetDial, "/salp/official/im/x"); err != nil {
		t.Fatalf("wildcard child denied: %v", err)
	}
}
