package ipv6

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"errors"
	"fmt"
	"net"
	"time"
)

const (
	punchReq         = "request"
	punchAck         = "ack"
	punchPayloadSize = 64
)

func punchAEAD(token []byte) (cipher.AEAD, error) {
	if len(token) < 16 {
		return nil, errors.New("ipv6: session token must be at least 16 bytes")
	}
	key, err := hkdf.Key(sha256.New, token, nil, "salp-ipv6-punch-v2", 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}

// BuildPunchPacket encrypts a fixed-size request or acknowledgement. Each
// session must use a fresh rendezvous secret unique to those two peers.
func BuildPunchPacket(kind string, sessionToken []byte, senderPeerID string) []byte {
	aead, err := punchAEAD(sessionToken)
	if err != nil {
		return nil
	}
	return sealPunch(aead, kind, senderPeerID)
}

func sealPunch(aead cipher.AEAD, kind, peerID string) []byte {
	if len(peerID) == 0 || len(peerID) > punchPayloadSize-2 {
		return nil
	}
	var plain [punchPayloadSize]byte
	switch kind {
	case punchReq:
		plain[0] = 1
	case punchAck:
		plain[0] = 2
	default:
		return nil
	}
	plain[1] = byte(len(peerID))
	copy(plain[2:], peerID)
	return aead.Seal(nil, nil, plain[:], nil)
}

func VerifyPunchPacket(raw []byte, sessionToken []byte) (kind string, senderPeerID string, ok bool) {
	aead, err := punchAEAD(sessionToken)
	if err != nil {
		return "", "", false
	}
	return openPunch(aead, raw)
}

func openPunch(aead cipher.AEAD, raw []byte) (kind string, senderPeerID string, ok bool) {
	if len(raw) != punchPayloadSize+aead.Overhead() {
		return "", "", false
	}
	plain, err := aead.Open(nil, nil, raw, nil)
	if err != nil {
		return "", "", false
	}
	switch plain[0] {
	case 1:
		kind = punchReq
	case 2:
		kind = punchAck
	default:
		return "", "", false
	}
	n := int(plain[1])
	if n == 0 || n > len(plain)-2 {
		return "", "", false
	}
	return kind, string(plain[2 : 2+n]), true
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
	aead, err := punchAEAD(sessionToken)
	if err != nil {
		return nil, err
	}
	if len(selfPeerID) == 0 || len(selfPeerID) > punchPayloadSize-2 || len(expectedPeerID) == 0 || selfPeerID == expectedPeerID {
		return nil, errors.New("ipv6: invalid rendezvous identities")
	}
	send := func(kind string, address *net.UDPAddr) {
		_, _ = localConn.WriteTo(sealPunch(aead, kind, selfPeerID), address)
	}

	punchCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()

	gotReq := false
	gotAck := false
	var confirmedPeer *net.UDPAddr

	ticker := time.NewTicker(40 * time.Millisecond)
	defer ticker.Stop()

	// Fire initial outbound packet immediately to create the local stateful firewall entry.
	send(punchReq, target)

	buf := make([]byte, 512)
	for {
		if gotReq && gotAck && confirmedPeer != nil {
			// Send one final ACK so the remote peer also exits cleanly.
			send(punchAck, confirmedPeer)
			return confirmedPeer, nil
		}
		select {
		case <-punchCtx.Done():
			return nil, fmt.Errorf("ipv6: simultaneous firewall punch timed out: %w", punchCtx.Err())
		case <-ticker.C:
			send(punchReq, target)
			if gotReq && confirmedPeer != nil {
				send(punchAck, confirmedPeer)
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
		kind, sender, valid := openPunch(aead, buf[:n])
		if !valid || sender == selfPeerID {
			continue
		}
		if !bytes.Equal([]byte(sender), []byte(expectedPeerID)) {
			continue
		}
		confirmedPeer = udpFrom
		switch kind {
		case punchReq:
			gotReq = true
			send(punchAck, udpFrom)
		case punchAck:
			gotReq = true
			gotAck = true
		}
	}
}
