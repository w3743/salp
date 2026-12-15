package ipv6

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"fmt"
	"net"
	"time"
)

const (
	punchMagicReq = "SPUNCH1Q"
	punchMagicAck = "SPUNCH1A"
)

// BuildPunchPacket creates an HMAC-authenticated UDP hole-punch frame so stray
// internet scans cannot spoof or hijack a simultaneous firewall pinhole exchange.
func BuildPunchPacket(kind string, sessionToken []byte, senderPeerID string) []byte {
	body := make([]byte, 0, 8+2+len(senderPeerID)+32)
	body = append(body, kind[:8]...)
	body = append(body, byte(len(senderPeerID)>>8), byte(len(senderPeerID)))
	body = append(body, senderPeerID...)
	mac := hmac.New(sha256.New, sessionToken)
	mac.Write(body)
	return append(body, mac.Sum(nil)...)
}

// VerifyPunchPacket authenticates an incoming simultaneous hole-punch frame.
func VerifyPunchPacket(raw []byte, sessionToken []byte) (kind string, senderPeerID string, ok bool) {
	if len(raw) < 8+2+32 {
		return "", "", false
	}
	k := string(raw[:8])
	if k != punchMagicReq && k != punchMagicAck {
		return "", "", false
	}
	idLen := (int(raw[8]) << 8) | int(raw[9])
	if idLen <= 0 || 10+idLen+32 != len(raw) {
		return "", "", false
	}
	mac := hmac.New(sha256.New, sessionToken)
	mac.Write(raw[:10+idLen])
	if !hmac.Equal(mac.Sum(nil), raw[10+idLen:]) {
		return "", "", false
	}
	return k, string(raw[10 : 10+idLen]), true
}

// CoordinateSimultaneousPunch exchanges synchronized outbound UDP bursts between two
// IPv6 (or dual-stack) peers to open stateful firewall pinholes on both sides
// without requiring UPnP, port forwarding, or OS administrator privileges.
func CoordinateSimultaneousPunch(
	ctx context.Context,
	localConn net.PacketConn,
	target *net.UDPAddr,
	sessionToken []byte,
	selfPeerID string,
	expectedPeerID string,
) (*net.UDPAddr, error) {
	if localConn == nil || target == nil {
		return nil, errors.New("ipv6: nil connection or target for simultaneous punch")
	}
	if len(sessionToken) < 16 {
		return nil, errors.New("ipv6: session token must be at least 16 bytes")
	}
	reqPkt := BuildPunchPacket(punchMagicReq, sessionToken, selfPeerID)
	ackPkt := BuildPunchPacket(punchMagicAck, sessionToken, selfPeerID)

	punchCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()

	gotReq := false
	gotAck := false
	var confirmedPeer *net.UDPAddr

	ticker := time.NewTicker(40 * time.Millisecond)
	defer ticker.Stop()

	// Fire initial outbound packet immediately to create the local stateful firewall entry.
	_, _ = localConn.WriteTo(reqPkt, target)

	buf := make([]byte, 512)
	for {
		if gotReq && gotAck && confirmedPeer != nil {
			// Send one final ACK so the remote peer also exits cleanly.
			_, _ = localConn.WriteTo(ackPkt, confirmedPeer)
			return confirmedPeer, nil
		}
		select {
		case <-punchCtx.Done():
			return nil, fmt.Errorf("ipv6: simultaneous firewall punch timed out: %w", punchCtx.Err())
		case <-ticker.C:
			_, _ = localConn.WriteTo(reqPkt, target)
			if gotReq && confirmedPeer != nil {
				_, _ = localConn.WriteTo(ackPkt, confirmedPeer)
			}
		default:
		}

		_ = localConn.SetReadDeadline(time.Now().Add(25 * time.Millisecond))
		n, addr, err := localConn.ReadFrom(buf)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			return nil, err
		}
		udpFrom, ok := addr.(*net.UDPAddr)
		if !ok || udpFrom == nil {
			continue
		}
		kind, sender, valid := VerifyPunchPacket(buf[:n], sessionToken)
		if !valid || sender == selfPeerID {
			continue
		}
		if expectedPeerID != "" && !bytes.Equal([]byte(sender), []byte(expectedPeerID)) {
			continue
		}
		confirmedPeer = udpFrom
		switch kind {
		case punchMagicReq:
			gotReq = true
			_, _ = localConn.WriteTo(ackPkt, udpFrom)
		case punchMagicAck:
			gotReq = true
			gotAck = true
		}
	}
}
