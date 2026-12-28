package transport

import (
	"context"
	"net"
	"strings"
	"time"

	"github.com/w3743/salp/pkg/routing"
)

// ConnectivityProfile summarizes a node's live IPv6/IPv4 reachability and host environment
// to decide whether a terminal can safely offload relay, CAS seeding, and dual-stack bridging.
type ConnectivityProfile struct {
	HasGlobalIPv6     bool     `json:"has_global_ipv6"`
	GlobalIPv6Addrs   []string `json:"global_ipv6_addrs,omitempty"`
	IPv6InboundDirect bool     `json:"ipv6_inbound_direct"`
	IPv6Punchable     bool     `json:"ipv6_punchable"`
	HasConeIPv4       bool     `json:"has_cone_ipv4"`
	IsDualStack       bool     `json:"is_dual_stack"`
	OnACPower         bool     `json:"on_ac_power"`
	IsMeteredLink     bool     `json:"is_metered_link"`
	MeasuredUpBps     uint64   `json:"measured_up_bps"`
}

// GradeOptions customizes node capability detection (defaults probe real OS interfaces).
type GradeOptions struct {
	Seeds          []string
	ForcedCoreSeed bool
	AllowEdgeRelay bool
	OnACPower      *bool
	// IsMeteredLink overrides the metered-link state. nil means the
	// documented default: unmetered (SALP-L19's "OS hint or documented
	// default unmetered" alternative — no platform probe exists, so the
	// documented default is the contract). Production callers currently
	// leave it nil.
	IsMeteredLink *bool
	// MeasuredUpBps is the measured uplink estimate in bits/sec. 0 means
	// the documented default baseline: 4 MiB/s when unprobed. No production
	// measurement source feeds it yet (SALP-L19's "feed the initial value"
	// sub-item awaits a prober); production callers leave it 0 and the
	// baseline applies.
	MeasuredUpBps    uint64
	ListAddrsFn      func() ([]net.Addr, error)
	ProbeIPv6Inbound func(ctx context.Context, localIPv6 string, seeds []string) (direct bool, punchable bool)
	ProbeConeIPv4    func(ctx context.Context, seeds []string) bool
}

// PlatformOnACPower exposes the platform mains-power probe for grade
// injection (SALP-L19); nil where the platform does not report one.
func PlatformOnACPower() *bool { return platformOnACPower() }

const minEdgeRelayUploadBps = 1024 * 1024 // >= 1 MiB/s (~8 Mbps) uplink required to promote to EdgeRelay

// IsGlobalUnicastIPv6 reports whether ip is a globally routable public IPv6 GUA (2000::/3),
// excluding loopback, link-local, unique-local (fc00::/7), multicast, and 6to4/Teredo tunnels.
func IsGlobalUnicastIPv6(ip net.IP) bool {
	if ip == nil || ip.To4() != nil {
		return false
	}
	ip16 := ip.To16()
	if ip16 == nil || !ip16.IsGlobalUnicast() || ip16.IsPrivate() {
		return false
	}
	// Global Unicast Address block 2000::/3 (top 3 bits == 001 -> first byte 0x20..0x3f).
	if (ip16[0] & 0xe0) != 0x20 {
		return false
	}
	// Exclude Teredo (2001:0000::/32) and 6to4 (2002::/16) pseudo-tunnels.
	if ip16[0] == 0x20 && ip16[1] == 0x01 && ip16[2] == 0x00 && ip16[3] == 0x00 {
		return false
	}
	if ip16[0] == 0x20 && ip16[1] == 0x02 {
		return false
	}
	// Exclude RFC 3849 documentation prefix 2001:db8::/32 from live routing promotion.
	if ip16[0] == 0x20 && ip16[1] == 0x01 && ip16[2] == 0x0d && ip16[3] == 0xb8 {
		return false
	}
	return true
}

// DiscoverGlobalIPv6 enumerates local network interfaces for public IPv6 GUAs.
func DiscoverGlobalIPv6(listFn func() ([]net.Addr, error)) ([]string, bool, error) {
	if listFn == nil {
		listFn = net.InterfaceAddrs
	}
	addrs, err := listFn()
	if err != nil {
		return nil, false, err
	}
	var v6List []string
	seen := make(map[string]struct{})
	hasIPv4 := false
	for _, a := range addrs {
		var ip net.IP
		switch v := a.(type) {
		case *net.IPNet:
			ip = v.IP
		case *net.IPAddr:
			ip = v.IP
		}
		if ip == nil || ip.IsLoopback() {
			continue
		}
		if ip4 := ip.To4(); ip4 != nil {
			if !ip4.IsLinkLocalUnicast() {
				hasIPv4 = true
			}
			continue
		}
		if IsGlobalUnicastIPv6(ip) {
			s := ip.String()
			if _, ok := seen[s]; !ok {
				seen[s] = struct{}{}
				v6List = append(v6List, s)
			}
		}
	}
	return v6List, hasIPv4, nil
}

// EvaluateNodeGrade inspects the host's IPv6 reachability, dual-stack capability,
// and power/metered state. Relay promotion requires explicit opt-in via options.
func EvaluateNodeGrade(ctx context.Context, seeds []string) (ConnectivityProfile, routing.NodeRole, error) {
	return EvaluateNodeGradeWithOptions(ctx, GradeOptions{Seeds: seeds})
}

// EvaluateNodeGradeWithOptions evaluates node connectivity using injectable probes.
func EvaluateNodeGradeWithOptions(ctx context.Context, opts GradeOptions) (ConnectivityProfile, routing.NodeRole, error) {
	if err := ctx.Err(); err != nil {
		return ConnectivityProfile{}, routing.RoleLeaf, err
	}
	onAC := true
	if opts.OnACPower != nil {
		onAC = *opts.OnACPower
	}
	metered := false // SALP-L19 documented default: unmetered without an OS hint or injection.
	if opts.IsMeteredLink != nil {
		metered = *opts.IsMeteredLink
	}
	upBps := opts.MeasuredUpBps
	if upBps == 0 {
		upBps = 4 * 1024 * 1024 // default 4 MiB/s baseline when unprobed
	}

	v6Addrs, hasV4, err := DiscoverGlobalIPv6(opts.ListAddrsFn)
	if err != nil {
		return ConnectivityProfile{}, routing.RoleLeaf, err
	}
	prof := ConnectivityProfile{
		HasGlobalIPv6:   len(v6Addrs) > 0,
		GlobalIPv6Addrs: v6Addrs,
		OnACPower:       onAC,
		IsMeteredLink:   metered,
		MeasuredUpBps:   upBps,
	}

	if prof.HasGlobalIPv6 {
		if opts.ProbeIPv6Inbound != nil {
			pCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
			prof.IPv6InboundDirect, prof.IPv6Punchable = opts.ProbeIPv6Inbound(pCtx, v6Addrs[0], opts.Seeds)
			cancel()
		} else {
			prof.IPv6InboundDirect, prof.IPv6Punchable = defaultIPv6SocketProbe(v6Addrs[0], opts.Seeds)
		}
	}

	if hasV4 {
		if opts.ProbeConeIPv4 != nil {
			pCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
			prof.HasConeIPv4 = opts.ProbeConeIPv4(pCtx, opts.Seeds)
			cancel()
		} else {
			prof.HasConeIPv4 = true
		}
	}
	prof.IsDualStack = prof.HasGlobalIPv6 && prof.HasConeIPv4

	if opts.ForcedCoreSeed {
		return prof, routing.RoleCoreSeed, nil
	}
	// Never burden battery-powered, metered-hotspot, or low-uplink terminals with 3rd-party relay load.
	if !opts.AllowEdgeRelay || !prof.OnACPower || prof.IsMeteredLink || prof.MeasuredUpBps < minEdgeRelayUploadBps {
		return prof, routing.RoleLeaf, nil
	}
	if prof.HasGlobalIPv6 && (prof.IPv6InboundDirect || prof.IPv6Punchable) {
		return prof, routing.RoleEdgeRelay, nil
	}
	return prof, routing.RoleLeaf, nil
}

func defaultIPv6SocketProbe(localIPv6 string, seeds []string) (direct bool, punchable bool) {
	pc, err := net.ListenPacket("udp6", net.JoinHostPort(localIPv6, "0"))
	if err != nil {
		return false, false
	}
	_ = pc.Close()
	// With a bindable Global Unicast IPv6 UDP socket and no CGNAT port rewriting,
	// stateful firewall simultaneous UDP hole-punching is viable; direct inbound
	// requires seed echo confirmation or PCP pinhole confirmation.
	return false, ipv6SeedPunchable(seeds)
}

// ipv6SeedPunchable decides punch viability from the seed address family
// (SALP-L19): an IPv6 seed literal means the bindable GUA socket can be
// punched; IPv4-only seeds cannot punch a v6 socket.
func ipv6SeedPunchable(seeds []string) bool {
	for _, s := range seeds {
		if strings.Contains(s, "[") {
			return true
		}
	}
	return false
}
