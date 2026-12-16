// Package egress validates peer-supplied Internet destinations and pins dials to checked IPs.
package egress

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

var ErrDestination = errors.New("egress: only permitted public Internet destinations may be dialed")

var reserved = func() []netip.Prefix {
	var out []netip.Prefix
	for _, s := range strings.Fields("0.0.0.0/8 100.64.0.0/10 192.0.0.0/24 192.0.2.0/24 192.88.99.0/24 198.18.0.0/15 198.51.100.0/24 203.0.113.0/24 224.0.0.0/3 168.63.129.16/32 2001::/23 2001:db8::/32 2002::/16 3fff::/20") {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}()
var ipv6Public = netip.MustParsePrefix("2000::/3")

func Public(ip netip.Addr) bool {
	if !ip.IsValid() || ip.Zone() != "" {
		return false
	}
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || (ip.Is6() && !ipv6Public.Contains(ip)) {
		return false
	}
	for _, network := range reserved {
		if network.Contains(ip) {
			return false
		}
	}
	return true
}

func Port(s string) (uint16, error) {
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0, ErrDestination
		}
	}
	p, err := strconv.ParseUint(s, 10, 16)
	if err != nil || p == 0 {
		return 0, ErrDestination
	}
	return uint16(p), nil
}

type Lookup func(context.Context, string, string) ([]netip.Addr, error)

// Resolve checks every answer, rejects mixed public/private results and
// returns a numeric destination. Lookup is injectable for offline tests.
func Resolve(ctx context.Context, address string, lookup Lookup) (string, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil || host == "" || strings.ContainsAny(host, "% /\\") {
		return "", ErrDestination
	}
	p, err := Port(port)
	if err != nil {
		return "", err
	}
	ips := []netip.Addr{}
	if ip, err := netip.ParseAddr(host); err == nil {
		ips = append(ips, ip)
	} else {
		if lookup == nil {
			lookup = net.DefaultResolver.LookupNetIP
		}
		// Treat peer-supplied DNS names as absolute, never as local search suffixes.
		if !strings.Contains(strings.TrimSuffix(host, "."), ".") {
			return "", ErrDestination
		}
		ips, err = lookup(ctx, "ip", strings.TrimSuffix(host, ".")+".")
		if err != nil {
			return "", err
		}
	}
	if len(ips) == 0 {
		return "", ErrDestination
	}
	for _, ip := range ips {
		if !Public(ip) {
			return "", ErrDestination
		}
	}
	return net.JoinHostPort(ips[0].Unmap().String(), strconv.Itoa(int(p))), nil
}
func DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	target, err := Resolve(ctx, address, nil)
	if err != nil {
		return nil, err
	}
	return (&net.Dialer{}).DialContext(ctx, network, target)
}

// IPv6Target canonicalizes a literal public IPv6 address and numeric port.
func IPv6Target(address string) (string, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return "", ErrDestination
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || !ip.Is6() || ip.Is4In6() || !Public(ip) {
		return "", ErrDestination
	}
	p, err := Port(port)
	if err != nil {
		return "", err
	}
	return net.JoinHostPort(ip.String(), strconv.Itoa(int(p))), nil
}
