package node

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	// LANOnboardUDPPort is the dedicated UDP port for versioned LAN onboarding
	// discovery beacons (distinct from PublicGroupLANPort 17913 so both loops
	// never contend for the same socket across platforms).
	LANOnboardUDPPort uint16 = 17914

	lanOnboardInterval     = 3 * time.Second
	lanOnboardIfaceRefresh = 5 * time.Second
)

type lanOnboardIface struct {
	Name      string
	Addr      netip.Addr
	Prefix    netip.Prefix
	Broadcast netip.Addr
}

// isPrivateLANIPv4 reports whether addr is a unicast RFC1918 private IPv4
// address suitable for automatic same-subnet LAN onboarding.
func isPrivateLANIPv4(addr netip.Addr) bool {
	addr = addr.Unmap()
	return addr.Is4() && addr.IsPrivate() && !addr.IsLoopback() && !addr.IsLinkLocalUnicast() && !addr.IsMulticast() && !addr.IsUnspecified()
}

func localLANOnboardIfaces() []lanOnboardIface {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []lanOnboardIface
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 || iface.Flags&net.FlagBroadcast == 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok || ipNet.IP == nil {
				continue
			}
			ip4 := ipNet.IP.To4()
			if ip4 == nil {
				continue
			}
			addr := netip.AddrFrom4([4]byte{ip4[0], ip4[1], ip4[2], ip4[3]})
			if !isPrivateLANIPv4(addr) {
				continue
			}
			mask := ipNet.Mask
			if len(mask) == net.IPv6len {
				mask = mask[12:16]
			}
			ones, bits := net.IPMask(mask).Size()
			if bits != 32 || ones <= 0 || ones >= 31 {
				continue
			}
			prefix := netip.PrefixFrom(addr, ones).Masked()
			bcast := netip.AddrFrom4([4]byte{
				ip4[0] | ^mask[0],
				ip4[1] | ^mask[1],
				ip4[2] | ^mask[2],
				ip4[3] | ^mask[3],
			})
			out = append(out, lanOnboardIface{
				Name:      iface.Name,
				Addr:      addr,
				Prefix:    prefix,
				Broadcast: bcast,
			})
		}
	}
	return out
}

func matchLANOnboardIface(src netip.Addr, ifaces []lanOnboardIface) (string, netip.Prefix, bool) {
	src = src.Unmap()
	if !src.Is4() {
		return "", netip.Prefix{}, false
	}
	bestIdx := -1
	for i, iface := range ifaces {
		if !iface.Prefix.Contains(src) {
			continue
		}
		if bestIdx == -1 || iface.Prefix.Bits() > ifaces[bestIdx].Prefix.Bits() {
			bestIdx = i
		}
	}
	if bestIdx == -1 {
		return "", netip.Prefix{}, false
	}
	return ifaces[bestIdx].Name, ifaces[bestIdx].Prefix, true
}

func lanOnboardBroadcastTargets(ifaces []lanOnboardIface, port uint16) []*net.UDPAddr {
	seen := make(map[netip.Addr]bool, len(ifaces))
	var out []*net.UDPAddr
	for _, iface := range ifaces {
		if !iface.Broadcast.Is4() || seen[iface.Broadcast] {
			continue
		}
		seen[iface.Broadcast] = true
		out = append(out, net.UDPAddrFromAddrPort(netip.AddrPortFrom(iface.Broadcast, port)))
	}
	return out
}

func truncateUTF8(s string, maxBytes int) string {
	s = strings.TrimSpace(s)
	if len(s) <= maxBytes {
		return s
	}
	n := 0
	for i, r := range s {
		w := utf8.RuneLen(r)
		if i+w > maxBytes {
			break
		}
		n = i + w
	}
	return strings.TrimSpace(s[:n])
}

// sendLANOnboardBeacon encodes and transmits a single discovery beacon to dst.
func sendLANOnboardBeacon(conn *net.UDPConn, dst *net.UDPAddr, b LANOnboardBeacon) error {
	if conn == nil || dst == nil {
		return errors.New("lan onboarding: udp connection and destination required")
	}
	raw, err := EncodeLANOnboardBeacon(b)
	if err != nil {
		return err
	}
	_, err = conn.WriteToUDP(raw, dst)
	return err
}

// serveLANOnboardUDP reads onboarding beacons from conn, validates them against
// iface/subnet and the actual UDP sender address, and stores valid candidates in
// reg until ctx is canceled.
func serveLANOnboardUDP(
	ctx context.Context,
	conn *net.UDPConn,
	iface string,
	subnet netip.Prefix,
	reg *LANOnboardRegistry,
	nowFn func() time.Time,
) error {
	return serveLANOnboardUDPWithResolver(ctx, conn, func(netip.Addr) (string, netip.Prefix, bool) {
		return iface, subnet, true
	}, reg, nowFn)
}

func serveLANOnboardUDPWithResolver(
	ctx context.Context,
	conn *net.UDPConn,
	resolveFn func(netip.Addr) (string, netip.Prefix, bool),
	reg *LANOnboardRegistry,
	nowFn func() time.Time,
) error {
	if conn == nil || reg == nil || resolveFn == nil {
		return errors.New("lan onboarding: udp connection, resolver, and registry required")
	}
	if nowFn == nil {
		nowFn = time.Now
	}
	buf := make([]byte, lanOnboardMaxBytes+64)
	for {
		if err := ctx.Err(); err != nil {
			return nil
		}
		_ = conn.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
		n, src, err := conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			if errors.Is(err, net.ErrClosed) || ctx.Err() != nil {
				return nil
			}
			return err
		}
		if n <= 0 || n > lanOnboardMaxBytes {
			continue
		}
		iface, subnet, ok := resolveFn(src.Addr())
		if !ok {
			continue
		}
		// Copy only the received bytes; never trust any address embedded in payload.
		_, _ = reg.Ingest(iface, subnet, src.Addr(), buf[:n], nowFn())
	}
}

func startLANOnboardPresenceLoop(
	ctx context.Context,
	conn *net.UDPConn,
	targetsFn func() []*net.UDPAddr,
	resolveFn func(netip.Addr) (string, netip.Prefix, bool),
	beaconFn func(now time.Time) (LANOnboardBeacon, bool),
	interval time.Duration,
	notifyCh <-chan struct{},
	reg *LANOnboardRegistry,
	nowFn func() time.Time,
) {
	if conn == nil || reg == nil || resolveFn == nil {
		return
	}
	if interval <= 0 {
		interval = lanOnboardInterval
	}
	if nowFn == nil {
		nowFn = time.Now
	}
	go func() {
		defer recoverNodePanic("lan-onboard-closer")
		<-ctx.Done()
		_ = conn.Close()
	}()
	go func() {
		defer recoverNodePanic("lan-onboard-reader")
		_ = serveLANOnboardUDPWithResolver(ctx, conn, resolveFn, reg, nowFn)
	}()
	if targetsFn == nil || beaconFn == nil {
		return
	}
	go func() {
		defer recoverNodePanic("lan-onboard-sender")
		sendOnce := func() {
			b, ok := beaconFn(nowFn())
			if !ok {
				return
			}
			for _, dst := range targetsFn() {
				if ctx.Err() != nil {
					return
				}
				_ = sendLANOnboardBeacon(conn, dst, b)
			}
		}
		sendOnce()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-notifyCh:
				sendOnce()
			case <-ticker.C:
				sendOnce()
			}
		}
	}()
}

func (d *Node) buildLANOnboardBeacon(now time.Time) (LANOnboardBeacon, bool) {
	d.privateMu.Lock()
	ready := d.fabric != nil && !d.closing
	port := d.fabricListenPort
	d.privateMu.Unlock()
	if !ready || port == 0 || !isAllowedAutoPort(port, DefaultAutoListenPorts) {
		return LANOnboardBeacon{}, false
	}
	if d.ident == nil || strings.TrimSpace(d.ident.PeerID) == "" {
		return LANOnboardBeacon{}, false
	}
	label := ""
	if host, err := os.Hostname(); err == nil {
		label = truncateUTF8(host, 64)
	}
	return LANOnboardBeacon{
		Kind:        LANOnboardKind,
		Version:     LANOnboardVersion,
		CandidateID: d.ident.PeerID,
		Label:       label,
		Port:        port,
		SentAt:      now.Unix(),
	}, true
}

func (d *Node) startLANOnboardLoop(ctx context.Context) {
	if os.Getenv("SALP_DISABLE_LAN_DISCOVERY") == "1" {
		return
	}
	if d.ident == nil {
		return
	}
	lc := lanUDPListenConfig()
	pc, err := lc.ListenPacket(ctx, "udp4", fmt.Sprintf("0.0.0.0:%d", LANOnboardUDPPort))
	if err != nil {
		// F1 follow-up: a silent return hid multi-process port contention on
		// the fleet (C3743: four salp processes, one UDP 17914 owner, the rest
		// loopless with no log to show it). Make the degradation visible.
		log.Printf("salp lan onboarding disabled: %v", err)
		return
	}
	conn, ok := pc.(*net.UDPConn)
	if !ok {
		_ = pc.Close()
		return
	}
	notifyCh := make(chan struct{}, 1)
	d.privateMu.Lock()
	if d.closing || ctx.Err() != nil {
		d.privateMu.Unlock()
		_ = conn.Close()
		return
	}
	d.lanOnboardConn = conn
	d.lanOnboardNotify = notifyCh
	reg := d.ensureLANOnboardRegistry()
	d.privateMu.Unlock()

	var (
		ifaceMu      sync.Mutex
		cachedIfaces []lanOnboardIface
		cachedAt     time.Time
	)
	getIfaces := func(force bool) []lanOnboardIface {
		ifaceMu.Lock()
		defer ifaceMu.Unlock()
		if force || time.Since(cachedAt) >= lanOnboardIfaceRefresh {
			cachedIfaces = localLANOnboardIfaces()
			cachedAt = time.Now()
		}
		return cachedIfaces
	}

	startLANOnboardPresenceLoop(
		ctx,
		conn,
		func() []*net.UDPAddr {
			return lanOnboardBroadcastTargets(getIfaces(true), LANOnboardUDPPort)
		},
		func(src netip.Addr) (string, netip.Prefix, bool) {
			return matchLANOnboardIface(src, getIfaces(false))
		},
		d.buildLANOnboardBeacon,
		lanOnboardInterval,
		notifyCh,
		reg,
		time.Now,
	)
}
