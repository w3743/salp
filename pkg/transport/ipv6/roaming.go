package ipv6

import (
	"context"
	"net"
	"slices"
	"sort"
	"time"

	"github.com/w3743/salp/pkg/transport"
)

// WatchIPv6AddressChanges monitors the host's Global Unicast IPv6 addresses
// (detecting PPPoE prefix rotations and RFC 8981 temporary address refreshes)
// and invokes onChange whenever the sorted GUA set changes.
func WatchIPv6AddressChanges(
	ctx context.Context,
	interval time.Duration,
	listAddrsFn func() ([]net.Addr, error),
	onChange func(addrs []net.IPAddr),
) {
	if onChange == nil {
		return
	}
	if interval <= 0 {
		interval = 15 * time.Second
	}
	var prev []string
	check := func() {
		guas, _, err := transport.DiscoverGlobalIPv6(listAddrsFn)
		if err != nil {
			return
		}
		sort.Strings(guas)
		if slices.Equal(prev, guas) {
			return
		}
		prev = append([]string(nil), guas...)
		out := make([]net.IPAddr, 0, len(guas))
		for _, s := range guas {
			if ip := net.ParseIP(s); ip != nil {
				out = append(out, net.IPAddr{IP: ip})
			}
		}
		onChange(out)
	}

	check()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			check()
		}
	}
}
