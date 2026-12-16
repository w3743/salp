package egress

import (
	"context"
	"net/netip"
	"testing"
)

func TestPublic(t *testing.T) {
	for _, ip := range []string{"::1", "::ffff:127.0.0.1", "127.0.0.1", "10.0.0.2", "100.100.100.200", "169.254.169.254", "168.63.129.16", "fd00:ec2::254", "fe80::1%eth0", "64:ff9b::a00:1"} {
		if Public(netip.MustParseAddr(ip)) {
			t.Errorf("permitted %s", ip)
		}
	}
	for _, ip := range []string{"8.8.8.8", "2606:4700::1111"} {
		if !Public(netip.MustParseAddr(ip)) {
			t.Errorf("rejected %s", ip)
		}
	}
}
func TestResolvePinsAndRejectsMixedAnswers(t *testing.T) {
	for _, mixed := range []bool{false, true} {
		calls := 0
		target, err := Resolve(t.Context(), "example.test:443", func(_ context.Context, network, host string) ([]netip.Addr, error) {
			calls++
			if network != "ip" || host != "example.test." {
				t.Fatalf("lookup %s %s", network, host)
			}
			result := []netip.Addr{netip.MustParseAddr("8.8.8.8")}
			if mixed {
				result = append(result, netip.MustParseAddr("127.0.0.1"))
			}
			return result, nil
		})
		if calls != 1 || (mixed && err == nil) || (!mixed && (err != nil || target != "8.8.8.8:443")) {
			t.Fatalf("mixed %v: %q %v (%d calls)", mixed, target, err, calls)
		}
	}
}
