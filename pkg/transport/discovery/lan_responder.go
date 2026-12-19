package discovery

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"time"
)

// ServeLAN answers discovery queries for one minute on an explicitly selected
// interface. The caller cancels the window when the listener or profile changes.
func ServeLAN(ctx context.Context, local netip.Prefix, endpoint netip.AddrPort) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !usableHost(local, local.Addr()) || endpoint.Addr() != local.Addr() || endpoint.Port() < LANPortFirst || endpoint.Port() > LANPortLast {
		return errors.New("LAN discovery requires a matching private listener")
	}
	addr := netip.AddrPortFrom(local.Addr(), LANDiscoveryPort)
	c, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(addr))
	if err != nil {
		return err
	}
	return serveQueries(ctx, c, local, endpoint.Port(), time.Minute)
}

// One fixed-size budget per window bounds both reply traffic and memory even
// when many different source addresses appear. Do not reflect to service ports.
type replyBudget struct {
	start   time.Time
	sources map[netip.Addr]bool
}

func (b *replyBudget) allow(now time.Time, ip netip.Addr) bool {
	if b.sources == nil || now.Sub(b.start) >= time.Second {
		b.start = now
		b.sources = make(map[netip.Addr]bool)
	}
	if b.sources[ip] || len(b.sources) >= 8 {
		return false
	}
	b.sources[ip] = true
	return true
}

func serveQueries(ctx context.Context, c discoverySocket, local netip.Prefix, port uint16, window time.Duration) error {
	defer c.Close()
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := c.SetDeadline(time.Now().Add(window)); err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	var budget replyBudget
	var buf [65535]byte
	for {
		n, src, err := c.ReadFromUDPAddrPort(buf[:])
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if errors.Is(err, os.ErrDeadlineExceeded) {
			return nil
		}
		if err != nil {
			return err
		}
		if src.Port() < 1024 || src.Port() == LANDiscoveryPort {
			continue
		}
		reply := LANReply(local, src.Addr(), buf[:n], port)
		if reply == nil || !budget.allow(time.Now(), src.Addr()) {
			continue
		}
		if _, err = c.WriteToUDPAddrPort(reply, src); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return err
		}
	}
}
