package easytier

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/w3743/salp/pkg/transport"
)

// Compile-time check that *Adapter satisfies the optional DatagramTransport interface.
var _ transport.DatagramTransport = (*Adapter)(nil)

// ListenDatagram opens a userspace UDP datagram socket through the embedded
// EasyTier instance's Instance.ListenPacket (SAFE_VIRTUAL_LAN_DESIGN.md §9.1).
//
// Known limitations from easytier-go KNOWN_LIMITATIONS.md:
//   - First inbound flow: a newly bound ListenPacket socket installs an exact
//     UDP data-plane flow after sending to a peer, so the first inbound
//     datagram from a previously unseen peer may be dropped until a reciprocal
//     send occurs. Callers should prime the path or send first from the client
//     after negotiating the session over StreamMux.
//   - Reassembly limit: smoltcp tracks at most 16 disjoint IPv4 reassembly
//     segments, so highly out-of-order max-size (65507B) datagrams can drop.
//     DefaultMaxDatagramPayload (1400B) avoids fragmentation.
//   - Bind uniqueness: each (protocol, bind address) pair must be unique.
//     Adapter tracks active UDP binds and rejects duplicates before calling
//     into easytier-go.
func (a *Adapter) ListenDatagram(ctx context.Context, bindAddr string, maxPayload int) (transport.DatagramConn, error) {
	if ctx == nil {
		return nil, errors.New("easytier: nil context")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if maxPayload <= 0 {
		maxPayload = transport.DefaultMaxDatagramPayload
	}
	if maxPayload > transport.MaxDatagramPayload {
		return nil, fmt.Errorf("easytier: max payload %d exceeds %d", maxPayload, transport.MaxDatagramPayload)
	}
	if strings.TrimSpace(bindAddr) == "" {
		bindAddr = "0.0.0.0:0"
	}
	normAddr, err := normalizeUDPBindAddr(bindAddr)
	if err != nil {
		return nil, err
	}
	a.mu.Lock()
	instance := a.instance
	if instance == nil {
		a.mu.Unlock()
		return nil, errors.New("easytier: adapter not started")
	}
	if a.udpBinds == nil {
		a.udpBinds = make(map[string]struct{})
	}
	// Reject non-ephemeral duplicate binds up front per KNOWN_LIMITATIONS.md.
	if normAddr.Port() != 0 {
		key := "udp4:" + normAddr.String()
		if _, exists := a.udpBinds[key]; exists {
			a.mu.Unlock()
			return nil, fmt.Errorf("easytier: udp bind %s already active: %w", normAddr, transport.ErrAddrInUse)
		}
		a.udpBinds[key] = struct{}{}
	}
	a.mu.Unlock()

	conn, err := instance.ListenPacket("udp4", normAddr.String())
	if err != nil {
		if normAddr.Port() != 0 {
			a.releaseUDPBind("udp4:" + normAddr.String())
		}
		return nil, fmt.Errorf("easytier: listen packet %s: %w", normAddr, err)
	}
	actualKey := ""
	if local := conn.LocalAddr(); local != nil {
		if ap, ok := udpAddrPort(local); ok {
			actualKey = "udp4:" + ap.String()
			a.mu.Lock()
			if a.udpBinds == nil {
				a.udpBinds = make(map[string]struct{})
			}
			a.udpBinds[actualKey] = struct{}{}
			a.mu.Unlock()
		}
	}
	if normAddr.Port() != 0 {
		actualKey = "udp4:" + normAddr.String()
	}
	return &packetDatagramConn{
		adapter:    a,
		conn:       conn,
		maxPayload: maxPayload,
		bindKey:    actualKey,
	}, nil
}

func (a *Adapter) releaseUDPBind(key string) {
	if key == "" {
		return
	}
	a.mu.Lock()
	delete(a.udpBinds, key)
	a.mu.Unlock()
}

// PeerPath queries the EasyTier routing table for the current path type
// (direct vs relay) and observed RTT to peerID (an IPv4 address or ip:port).
func (a *Adapter) PeerPath(ctx context.Context, peerID string) (transport.DatagramPath, error) {
	targetIP, ok := parsePeerIPv4(peerID)
	if !ok {
		return transport.DatagramPath{}, fmt.Errorf("easytier: peer %q has no IPv4 overlay address", peerID)
	}
	a.mu.Lock()
	instance := a.instance
	a.mu.Unlock()
	if instance == nil {
		return transport.DatagramPath{}, errors.New("easytier: adapter not started")
	}
	routes, err := instance.ListRoute(ctx)
	if err != nil {
		return transport.DatagramPath{}, err
	}
	snapshot := make(map[netip.Addr]transport.DatagramPath, len(routes))
	for _, route := range routes {
		raw := route.GetIpv4Addr().GetAddress().GetAddr()
		if raw == 0 {
			continue
		}
		var octets [4]byte
		binary.BigEndian.PutUint32(octets[:], raw)
		ip := netip.AddrFrom4(octets)
		pathType := transport.PathRelay
		if route.GetCost() == 1 || (route.GetPeerId() != 0 && route.GetNextHopPeerId() == route.GetPeerId()) {
			pathType = transport.PathDirect
		}
		var rtt time.Duration
		if ms := route.GetPathLatency(); ms > 0 {
			rtt = time.Duration(ms) * time.Millisecond
		}
		snapshot[ip] = transport.DatagramPath{Type: pathType, RTT: rtt}
	}
	a.mu.Lock()
	a.pathCache = snapshot
	a.mu.Unlock()
	if path, found := snapshot[targetIP]; found {
		return path, nil
	}
	return transport.DatagramPath{Type: transport.PathUnknown}, nil
}

func (a *Adapter) cachedPeerPath(addr net.Addr) transport.DatagramPath {
	ap, ok := udpAddrPort(addr)
	if !ok {
		return transport.DatagramPath{}
	}
	a.mu.Lock()
	p := a.pathCache[ap.Addr().Unmap()]
	a.mu.Unlock()
	return p
}

type packetDatagramConn struct {
	adapter    *Adapter
	conn       net.PacketConn
	maxPayload int
	bindKey    string
	closeOnce  sync.Once
	closeErr   error
}

func (c *packetDatagramConn) MaxPayload() int     { return c.maxPayload }
func (c *packetDatagramConn) LocalAddr() net.Addr { return c.conn.LocalAddr() }

func (c *packetDatagramConn) ReadDatagram(ctx context.Context, buf []byte) (int, transport.DatagramMeta, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return 0, transport.DatagramMeta{}, err
		}
		if dl, ok := ctx.Deadline(); ok {
			_ = c.conn.SetReadDeadline(dl)
		} else {
			_ = c.conn.SetReadDeadline(time.Time{})
		}
		stop := context.AfterFunc(ctx, func() {
			_ = c.conn.SetReadDeadline(time.Unix(0, 1))
		})
		defer stop()
	}
	n, addr, err := c.conn.ReadFrom(buf)
	if err != nil {
		if ctx != nil && ctx.Err() != nil {
			return 0, transport.DatagramMeta{}, ctx.Err()
		}
		return 0, transport.DatagramMeta{}, err
	}
	if n > c.maxPayload {
		return 0, transport.DatagramMeta{}, transport.ErrDatagramTooLarge
	}
	meta := transport.DatagramMeta{
		Addr: addr,
		Path: c.adapter.cachedPeerPath(addr),
	}
	if addr != nil {
		meta.PeerID = addr.String()
	}
	return n, meta, nil
}

func (c *packetDatagramConn) WriteDatagram(ctx context.Context, peerID string, payload []byte) error {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	if len(payload) > c.maxPayload {
		return transport.ErrDatagramTooLarge
	}
	ap, err := netip.ParseAddrPort(strings.TrimSpace(peerID))
	if err != nil {
		if _, addrPart, ok := strings.Cut(peerID, "@"); ok {
			ap, err = netip.ParseAddrPort(strings.TrimSpace(addrPart))
		}
	}
	if err != nil || !ap.Addr().Unmap().Is4() || ap.Port() == 0 {
		return fmt.Errorf("easytier: invalid IPv4 datagram peer %q", peerID)
	}
	if ctx != nil {
		if dl, ok := ctx.Deadline(); ok {
			_ = c.conn.SetWriteDeadline(dl)
		} else {
			_ = c.conn.SetWriteDeadline(time.Time{})
		}
	}
	_, err = c.conn.WriteTo(payload, net.UDPAddrFromAddrPort(netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())))
	return err
}

func (c *packetDatagramConn) Close() error {
	c.closeOnce.Do(func() {
		c.adapter.releaseUDPBind(c.bindKey)
		c.closeErr = c.conn.Close()
	})
	return c.closeErr
}

func normalizeUDPBindAddr(raw string) (netip.AddrPort, error) {
	ap, err := netip.ParseAddrPort(strings.TrimSpace(raw))
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("easytier: invalid UDP bind address %q: %w", raw, err)
	}
	ip := ap.Addr().Unmap()
	if !ip.Is4() {
		return netip.AddrPort{}, fmt.Errorf("easytier: UDP bind address %q must be IPv4", raw)
	}
	return netip.AddrPortFrom(ip, ap.Port()), nil
}

func udpAddrPort(addr net.Addr) (netip.AddrPort, bool) {
	if addr == nil {
		return netip.AddrPort{}, false
	}
	if ua, ok := addr.(*net.UDPAddr); ok {
		return ua.AddrPort(), true
	}
	ap, err := netip.ParseAddrPort(addr.String())
	return ap, err == nil
}

func parsePeerIPv4(peerID string) (netip.Addr, bool) {
	s := strings.TrimSpace(peerID)
	if _, addrPart, ok := strings.Cut(s, "@"); ok {
		s = strings.TrimSpace(addrPart)
	}
	if ap, err := netip.ParseAddrPort(s); err == nil {
		ip := ap.Addr().Unmap()
		return ip, ip.Is4()
	}
	if ip, err := netip.ParseAddr(s); err == nil {
		ip = ip.Unmap()
		return ip, ip.Is4()
	}
	return netip.Addr{}, false
}
