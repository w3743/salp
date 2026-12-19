package discovery

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net/netip"
)

// LANProbe belongs to one short-lived discovery round on one interface.
// The nonce correlates replies, not identities. Private admission is separate.
type LANProbe struct {
	local netip.Prefix
	nonce [16]byte
}

const (
	probeHeader  = "SLP\x01"
	probeSize    = len(probeHeader) + 16
	LANPortFirst = 11010
	LANPortLast  = 11012
)

func NewLANProbe(local netip.Prefix) (*LANProbe, error) {
	if !usableHost(local, local.Addr()) {
		return nil, errors.New("LAN probe requires a private IPv4 host prefix")
	}
	p := &LANProbe{local: local}
	if _, err := rand.Read(p.nonce[:]); err != nil {
		return nil, err
	}
	return p, nil
}

// Query contains neither a stable device identifier nor an advertised address.
func (p *LANProbe) Query() []byte { return append([]byte(probeHeader), p.nonce[:]...) }

func usableHost(local netip.Prefix, ip netip.Addr) bool {
	if !local.IsValid() || !ip.Is4() || !ip.IsPrivate() || !local.Contains(ip) || local.Bits() > 30 || local.Bits() < 8 {
		return false
	}
	// A misconfigured mask must not direct probes outside the private block.
	end := local.Addr().As4()
	binary.BigEndian.PutUint32(end[:], binary.BigEndian.Uint32(end[:])|(^uint32(0)>>local.Bits()))
	if !local.Masked().Addr().IsPrivate() || !netip.AddrFrom4(end).IsPrivate() {
		return false
	}
	hostMask := ^uint32(0) >> local.Bits()
	raw := ip.As4()
	host := binary.BigEndian.Uint32(raw[:]) & hostMask
	return host != 0 && host != hostMask
}

func sameLAN(local netip.Prefix, from netip.Addr) bool {
	return from != local.Addr() && usableHost(local, local.Addr()) && usableHost(local, from)
}

// LANReply may be sent only to the source of a query on the selected interface.
func LANReply(local netip.Prefix, from netip.Addr, query []byte, port uint16) []byte {
	if len(query) != probeSize || string(query[:len(probeHeader)]) != probeHeader ||
		port < LANPortFirst || port > LANPortLast || !sameLAN(local, from) {
		return nil
	}
	return binary.BigEndian.AppendUint16(bytes.Clone(query), port)
}

// Candidate uses only the observed source address, never an address from the wire.
func (p *LANProbe) Candidate(from netip.Addr, reply []byte) (netip.AddrPort, bool) {
	if len(reply) != probeSize+2 || !bytes.Equal(reply[:probeSize], p.Query()) || !sameLAN(p.local, from) {
		return netip.AddrPort{}, false
	}
	port := binary.BigEndian.Uint16(reply[probeSize:])
	if port < LANPortFirst || port > LANPortLast {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(from, port), true
}
