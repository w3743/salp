package transport

import (
	"context"
	"net"
	"testing"

	"github.com/w3743/salp/pkg/routing"
)

func mustCIDRAddr(t *testing.T, cidr string) net.Addr {
	t.Helper()
	ip, ipNet, err := net.ParseCIDR(cidr)
	if err != nil {
		t.Fatal(err)
	}
	ipNet.IP = ip
	return ipNet
}

// TestGradeOptionsDocumentedDefaults pins the SALP-L19 documented defaults:
// nil IsMeteredLink -> unmetered, 0 MeasuredUpBps -> the 4 MiB/s unprobed
// baseline, nil OnACPower -> true. All three are option-derived, so the
// assertions are deterministic regardless of host connectivity.
func TestGradeOptionsDocumentedDefaults(t *testing.T) {
	prof, _, err := EvaluateNodeGradeWithOptions(context.Background(), GradeOptions{})
	if err != nil {
		t.Fatalf("evaluate with empty options: %v", err)
	}
	if prof.IsMeteredLink {
		t.Fatal("nil IsMeteredLink must default to unmetered")
	}
	if prof.MeasuredUpBps != 4*1024*1024 {
		t.Fatalf("zero MeasuredUpBps must default to the 4 MiB/s baseline, got %d", prof.MeasuredUpBps)
	}
	if !prof.OnACPower {
		t.Fatal("nil OnACPower must default to true")
	}
}

func TestEvaluateNodeGradeDynamicPromotionAndSafetyDemotion(t *testing.T) {
	ctx := context.Background()
	boolPtr := func(v bool) *bool { return &v }

	// 1. Home dual-stack PC with real Global IPv6 (2408::/32 China Unicom example), AC power, unmetered -> RoleEdgeRelay
	prof, role, err := EvaluateNodeGradeWithOptions(ctx, GradeOptions{
		AllowEdgeRelay: true,
		OnACPower:      boolPtr(true),
		IsMeteredLink:  boolPtr(false),
		MeasuredUpBps:  5 * 1024 * 1024,
		ListAddrsFn: func() ([]net.Addr, error) {
			return []net.Addr{
				mustCIDRAddr(t, "192.168.1.25/24"),
				mustCIDRAddr(t, "fe80::1234/64"),
				mustCIDRAddr(t, "fd00::1234/64"),
				mustCIDRAddr(t, "2408:8207:1234:5678::abcd/64"),
			}, nil
		},
		ProbeIPv6Inbound: func(context.Context, string, []string) (bool, bool) {
			return false, true // stateful firewall present, simultaneous punch viable
		},
		ProbeConeIPv4: func(context.Context, []string) bool { return true },
	})
	if err != nil {
		t.Fatal(err)
	}
	if role != routing.RoleEdgeRelay || !prof.HasGlobalIPv6 || !prof.IsDualStack {
		t.Fatalf("expected RoleEdgeRelay dual-stack promotion, got role=%s prof=%+v", role, prof)
	}

	// 2. Same IPv6 address on metered mobile hotspot or battery -> strictly demoted to RoleLeaf
	_, roleMetered, err := EvaluateNodeGradeWithOptions(ctx, GradeOptions{
		AllowEdgeRelay: true,
		OnACPower:      boolPtr(true),
		IsMeteredLink:  boolPtr(true),
		MeasuredUpBps:  5 * 1024 * 1024,
		ListAddrsFn: func() ([]net.Addr, error) {
			return []net.Addr{mustCIDRAddr(t, "2409:8a00:1111:2222::1/64")}, nil
		},
		ProbeIPv6Inbound: func(context.Context, string, []string) (bool, bool) { return true, true },
	})
	if err != nil || roleMetered != routing.RoleLeaf {
		t.Fatalf("expected metered link to stay RoleLeaf, got %s (err=%v)", roleMetered, err)
	}

	// 3. Only ULA / Teredo / doc IPv6 or pure CGNAT IPv4 -> stays RoleLeaf
	profNoGUA, roleNoGUA, err := EvaluateNodeGradeWithOptions(ctx, GradeOptions{
		ListAddrsFn: func() ([]net.Addr, error) {
			return []net.Addr{
				mustCIDRAddr(t, "100.64.10.5/10"),
				mustCIDRAddr(t, "fc00::99/64"),
				mustCIDRAddr(t, "2001:0000:4136:e378:8000:63bf:3fff:fdd2/32"), // Teredo
				mustCIDRAddr(t, "2001:db8::1/64"),                             // Documentation
			}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if profNoGUA.HasGlobalIPv6 || roleNoGUA != routing.RoleLeaf {
		t.Fatalf("expected pseudo/non-GUA IPv6 rejected and RoleLeaf, got role=%s prof=%+v", roleNoGUA, profNoGUA)
	}
}

func TestDefaultIPv6SocketProbeSeedBranch(t *testing.T) {
	// A bindable v6 socket is required for either outcome; with seeds present
	// the punch decision must follow the seed address family (SALP-L19).
	if !ipv6SeedPunchable([]string{"[2001:db8::2]:11010"}) {
		t.Fatal("ipv6 seed not punchable")
	}
	if ipv6SeedPunchable([]string{"10.0.0.1:11010"}) {
		t.Fatal("ipv4-only seed reported punchable")
	}
	if ipv6SeedPunchable(nil) {
		t.Fatal("empty seeds reported punchable")
	}
}
