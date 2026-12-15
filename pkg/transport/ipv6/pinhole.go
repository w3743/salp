// Package ipv6 implements IPv6 stateful firewall hole-punching, PCP/UPnP pinhole
// requests, prefix-rotation roaming watchers, and dual-stack IPv4-island bridging
// so home terminals carry bulk Salp traffic without administrator privileges.
package ipv6

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"time"
)

const (
	pcpVersion2   = 2
	pcpOpcodeMap  = 1
	pcpDefaultPrt = 5351
	pcpPacketSize = 60
	protoUDP      = 17
)

// ErrPinholeUnsupported indicates no local PCP-capable gateway responded.
var ErrPinholeUnsupported = errors.New("ipv6: router PCP pinhole unavailable")

// BuildPCPMapRequest constructs an RFC 6887 PCP v2 MAP request packet asking a
// home router's stateful IPv6 firewall to open an inbound pinhole for localIP:port.
func BuildPCPMapRequest(localIP net.IP, nonce [12]byte, protocol uint8, port uint16, lifetimeSec uint32) ([]byte, error) {
	ip16 := localIP.To16()
	if ip16 == nil || localIP.To4() != nil {
		return nil, errors.New("ipv6: PCP pinhole requires a 128-bit IPv6 address")
	}
	if port == 0 {
		return nil, errors.New("ipv6: port must be non-zero")
	}
	pkt := make([]byte, pcpPacketSize)
	pkt[0] = pcpVersion2
	pkt[1] = pcpOpcodeMap // R=0 (request), Opcode=1 (MAP)
	// bytes 2..3 reserved
	binary.BigEndian.PutUint32(pkt[4:8], lifetimeSec)
	copy(pkt[8:24], ip16)

	// MAP Opcode-specific payload (36 bytes):
	// 24..36: Mapping Nonce (12 bytes)
	copy(pkt[24:36], nonce[:])
	pkt[36] = protocol
	// 37..39: Reserved
	binary.BigEndian.PutUint16(pkt[40:42], port) // Internal Port
	binary.BigEndian.PutUint16(pkt[42:44], port) // Suggested External Port
	copy(pkt[44:60], ip16)                       // Suggested External IPv6 Address
	return pkt, nil
}

// ParsePCPMapResponse validates an RFC 6887 PCP v2 MAP response packet.
func ParsePCPMapResponse(raw []byte, expectedNonce [12]byte) (grantedLifetime uint32, externalPort uint16, err error) {
	if len(raw) < pcpPacketSize {
		return 0, 0, errors.New("ipv6: short PCP response")
	}
	if raw[0] != pcpVersion2 || raw[1] != (0x80|pcpOpcodeMap) {
		return 0, 0, fmt.Errorf("ipv6: unexpected PCP header v=%d op=0x%x", raw[0], raw[1])
	}
	resultCode := raw[3]
	if resultCode != 0 {
		return 0, 0, fmt.Errorf("ipv6: PCP gateway rejected pinhole (code=%d)", resultCode)
	}
	var gotNonce [12]byte
	copy(gotNonce[:], raw[24:36])
	if gotNonce != expectedNonce {
		return 0, 0, errors.New("ipv6: PCP response nonce mismatch")
	}
	grantedLifetime = binary.BigEndian.Uint32(raw[4:8])
	externalPort = binary.BigEndian.Uint16(raw[42:44])
	return grantedLifetime, externalPort, nil
}

// RequestIPv6Pinhole sends a PCP MAP request to gatewayAddr (or auto-discovered
// link-local all-routers / gateway address) to open an inbound IPv6 firewall pinhole,
// returning a cleanup closure that sends a 0-lifetime delete MAP request.
func RequestIPv6Pinhole(ctx context.Context, gatewayAddr string, localIP net.IP, port uint16, ttl time.Duration) (func(), error) {
	if ttl <= 0 {
		ttl = 30 * time.Minute
	}
	if gatewayAddr == "" {
		return nil, ErrPinholeUnsupported
	}
	var nonce [12]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, err
	}
	req, err := BuildPCPMapRequest(localIP, nonce, protoUDP, port, uint32(ttl.Seconds()))
	if err != nil {
		return nil, err
	}
	gwUDP, err := net.ResolveUDPAddr("udp", gatewayAddr)
	if err != nil {
		return nil, err
	}
	network := "udp6"
	if gwUDP.IP != nil && gwUDP.IP.To4() != nil {
		network = "udp4"
	}
	conn, err := net.DialUDP(network, nil, gwUDP)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrPinholeUnsupported, err)
	}
	defer conn.Close()

	deadline := time.Now().Add(800 * time.Millisecond)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = conn.SetDeadline(deadline)
	if _, err := conn.Write(req); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrPinholeUnsupported, err)
	}
	buf := make([]byte, 128)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrPinholeUnsupported, err)
	}
	if _, _, err := ParsePCPMapResponse(buf[:n], nonce); err != nil {
		return nil, err
	}

	cleanup := func() {
		delPkt, err := BuildPCPMapRequest(localIP, nonce, protoUDP, port, 0)
		if err != nil {
			return
		}
		c, err := net.DialUDP(network, nil, gwUDP)
		if err != nil {
			return
		}
		defer c.Close()
		_ = c.SetWriteDeadline(time.Now().Add(300 * time.Millisecond))
		_, _ = c.Write(delPkt)
	}
	return cleanup, nil
}
