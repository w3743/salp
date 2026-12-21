package node

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"time"
)

// isPrivateLANIPv4 reports whether addr is a unicast RFC1918 private IPv4
// address suitable for automatic same-subnet LAN onboarding.
func isPrivateLANIPv4(addr netip.Addr) bool {
	addr = addr.Unmap()
	return addr.Is4() && addr.IsPrivate() && !addr.IsLoopback() && !addr.IsLinkLocalUnicast() && !addr.IsMulticast() && !addr.IsUnspecified()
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
	if conn == nil || reg == nil {
		return errors.New("lan onboarding: udp connection and registry required")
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
		// Copy only the received bytes; never trust any address embedded in payload.
		_, _ = reg.Ingest(iface, subnet, src.Addr(), buf[:n], nowFn())
	}
}
