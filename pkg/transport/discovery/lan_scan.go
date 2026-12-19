package discovery

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os"
	"time"
)

const (
	LANDiscoveryPort = 17913
	maxCandidates    = 32
)

// ScanLAN sends a single directed broadcast on the selected private subnet.
// Results are untrusted, scoped to this round and never dialled automatically.
func ScanLAN(ctx context.Context, local netip.Prefix) ([]netip.AddrPort, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	p, err := NewLANProbe(local)
	if err != nil {
		return nil, err
	}
	ip := local.Addr().As4()
	binary.BigEndian.PutUint32(ip[:], binary.BigEndian.Uint32(ip[:])|(^uint32(0)>>local.Bits()))
	target := netip.AddrPortFrom(netip.AddrFrom4(ip), LANDiscoveryPort)
	conn, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(local.Addr(), 0)))
	if err != nil {
		return nil, err
	}
	return p.scan(ctx, conn, target, 3*time.Second)
}

type discoverySocket interface {
	Close() error
	SetDeadline(time.Time) error
	ReadFromUDPAddrPort([]byte) (int, netip.AddrPort, error)
	WriteToUDPAddrPort([]byte, netip.AddrPort) (int, error)
}

// scan takes ownership of conn. A fixed deadline also bounds noisy rounds.
func (p *LANProbe) scan(ctx context.Context, conn discoverySocket, target netip.AddrPort, window time.Duration) ([]netip.AddrPort, error) {
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := conn.SetDeadline(time.Now().Add(window)); err != nil {
		return nil, err
	}
	if _, err := conn.WriteToUDPAddrPort(p.Query(), target); err != nil {
		return nil, err
	}
	var results []netip.AddrPort
	seen := make(map[netip.Addr]bool)
	var buf [65535]byte
	for len(results) < maxCandidates {
		n, src, err := conn.ReadFromUDPAddrPort(buf[:])
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if errors.Is(err, os.ErrDeadlineExceeded) {
			break
		}
		if err != nil {
			return nil, err
		}
		if src.Port() != target.Port() || seen[src.Addr()] {
			continue
		}
		if ep, ok := p.Candidate(src.Addr(), buf[:n]); ok {
			seen[src.Addr()] = true
			results = append(results, ep)
		}
	}
	return results, nil
}
