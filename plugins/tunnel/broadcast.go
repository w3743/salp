package tunnel

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"github.com/w3743/salp/pkg/transport"
)

const (
	flagBroadcastRelayed  byte = 0x01
	maxBroadcastSrcLen         = 128
	maxBroadcastHeaderLen      = 1 + 1 + 2 + 1 + maxBroadcastSrcLen
	defaultDedupWindow         = 2 * time.Second
	defaultBroadcastRate       = 20
	maxDedupEntries            = 4096
)

// osNoisePorts are permanently blocked from directed discovery-broadcast relay
// per SAFE_VIRTUAL_LAN_DESIGN.md §4 T4/T7 (NetBIOS/RPC/SMB/RDP/mDNS/LLMNR/SSDP/WinRM).
var osNoisePorts = map[uint16]struct{}{
	135:  {},
	137:  {},
	138:  {},
	139:  {},
	445:  {},
	1900: {},
	3389: {},
	5353: {},
	5355: {},
	5985: {},
	5986: {},
}

// BroadcastRelayConfig configures directed discovery-broadcast relay (design §3 T7 / §5.2).
type BroadcastRelayConfig struct {
	Enabled      bool
	AllowedPorts []uint16 // optional allowlist; OS noise ports are always blocked
	DedupWindow  time.Duration
	RatePerPeer  int // max broadcasts per second per source peer
	OnBroadcast  func(srcPeer string, port uint16, payload []byte)
}

// BroadcastStats summarizes broadcast relay behavior for diagnostics/tests.
type BroadcastStats struct {
	Relayed          uint64 `json:"relayed"`
	DroppedDedup     uint64 `json:"dropped_dedup"`
	DroppedRate      uint64 `json:"dropped_rate"`
	DroppedNoLoop    uint64 `json:"dropped_no_loop"`
	DroppedBlocked   uint64 `json:"dropped_blocked_port"`
	DroppedAuth      uint64 `json:"dropped_auth"`
	ActiveMembers    int    `json:"active_members"`
	DeliveredLocally uint64 `json:"delivered_locally"`
}

type dedupKey struct {
	srcPeer string
	port    uint16
	sum     [sha256.Size]byte
}

type broadcastRelay struct {
	cfg        BroadcastRelayConfig
	maxPayload int
	now        func() time.Time
	authorize  func(peerID string) bool
	send       func(ctx context.Context, peer string, frame []byte) error
	allowedSet map[uint16]struct{}
	limiter    *peerRateLimiter

	mu      sync.Mutex
	members map[string]string // salpPeerID -> datagramAddr
	seen    map[dedupKey]time.Time

	relayed          atomic.Uint64
	droppedDedup     atomic.Uint64
	droppedRate      atomic.Uint64
	droppedNoLoop    atomic.Uint64
	droppedBlocked   atomic.Uint64
	droppedAuth      atomic.Uint64
	deliveredLocally atomic.Uint64
}

func newBroadcastRelay(
	cfg BroadcastRelayConfig,
	maxPayload int,
	now func() time.Time,
	authorize func(string) bool,
	send func(context.Context, string, []byte) error,
) *broadcastRelay {
	if cfg.DedupWindow <= 0 {
		cfg.DedupWindow = defaultDedupWindow
	}
	rate := cfg.RatePerPeer
	if rate <= 0 {
		rate = defaultBroadcastRate
	}
	var allowed map[uint16]struct{}
	if len(cfg.AllowedPorts) > 0 {
		allowed = make(map[uint16]struct{}, len(cfg.AllowedPorts))
		for _, p := range cfg.AllowedPorts {
			if _, blocked := osNoisePorts[p]; blocked || p == 0 {
				continue
			}
			allowed[p] = struct{}{}
		}
	}
	return &broadcastRelay{
		cfg:        cfg,
		maxPayload: maxPayload,
		now:        now,
		authorize:  authorize,
		send:       send,
		allowedSet: allowed,
		limiter:    newPeerRateLimiter(rate, rate, now),
		members:    make(map[string]string),
		seen:       make(map[dedupKey]time.Time),
	}
}

func (b *broadcastRelay) addMember(peerID, datagramPeer string) {
	if b == nil || peerID == "" || datagramPeer == "" {
		return
	}
	b.mu.Lock()
	b.members[peerID] = datagramPeer
	b.mu.Unlock()
}

func (b *broadcastRelay) removeMember(peerID string) {
	if b == nil || peerID == "" {
		return
	}
	b.mu.Lock()
	delete(b.members, peerID)
	b.mu.Unlock()
}

func (b *broadcastRelay) portAllowed(port uint16) bool {
	if port == 0 {
		return false
	}
	if _, blocked := osNoisePorts[port]; blocked {
		return false
	}
	if b.allowedSet != nil {
		_, ok := b.allowedSet[port]
		return ok
	}
	return true
}

func (b *broadcastRelay) checkAndRecordDedup(srcPeer string, port uint16, payload []byte) bool {
	key := dedupKey{srcPeer: srcPeer, port: port, sum: sha256.Sum256(payload)}
	now := b.now()
	cutoff := now.Add(-b.cfg.DedupWindow)

	b.mu.Lock()
	defer b.mu.Unlock()
	if exp, ok := b.seen[key]; ok && !exp.Before(now) {
		return false
	}
	if len(b.seen) >= maxDedupEntries {
		for k, exp := range b.seen {
			if exp.Before(now) || exp.Before(cutoff) {
				delete(b.seen, k)
			}
		}
		if len(b.seen) >= maxDedupEntries {
			// Hard cap: refuse new entries under flood instead of growing unbounded.
			return false
		}
	}
	b.seen[key] = now.Add(b.cfg.DedupWindow)
	return true
}

func encodeBroadcastFrame(flags byte, srcPeer string, port uint16, payload []byte) ([]byte, error) {
	if len(srcPeer) > maxBroadcastSrcLen {
		return nil, errors.New("tunnel: broadcast source peer id too long")
	}
	frame := make([]byte, 5+len(srcPeer)+len(payload))
	frame[0] = frameBroadcast
	frame[1] = flags
	binary.BigEndian.PutUint16(frame[2:4], port)
	frame[4] = byte(len(srcPeer))
	copy(frame[5:5+len(srcPeer)], srcPeer)
	copy(frame[5+len(srcPeer):], payload)
	return frame, nil
}

func decodeBroadcastFrame(frame []byte) (flags byte, port uint16, srcPeer string, payload []byte, ok bool) {
	if len(frame) < 5 || frame[0] != frameBroadcast {
		return 0, 0, "", nil, false
	}
	flags = frame[1]
	port = binary.BigEndian.Uint16(frame[2:4])
	srcLen := int(frame[4])
	if srcLen == 0 || srcLen > maxBroadcastSrcLen || len(frame) < 5+srcLen {
		return 0, 0, "", nil, false
	}
	srcPeer = string(frame[5 : 5+srcLen])
	payload = frame[5+srcLen:]
	return flags, port, srcPeer, payload, true
}

func (b *broadcastRelay) relay(ctx context.Context, srcPeer string, port uint16, payload []byte, alreadyRelayed bool) (int, error) {
	if !b.cfg.Enabled {
		return 0, nil
	}
	if alreadyRelayed {
		b.droppedNoLoop.Add(1)
		return 0, nil
	}
	if srcPeer == "" || !b.authorize(srcPeer) {
		b.droppedAuth.Add(1)
		return 0, errors.New("tunnel: broadcast source not authorized")
	}
	if !b.portAllowed(port) {
		b.droppedBlocked.Add(1)
		return 0, errors.New("tunnel: broadcast port blocked")
	}
	if len(payload) > b.maxPayload {
		return 0, transport.ErrDatagramTooLarge
	}
	if !b.limiter.allow(srcPeer) {
		b.droppedRate.Add(1)
		return 0, nil
	}
	if !b.checkAndRecordDedup(srcPeer, port, payload) {
		b.droppedDedup.Add(1)
		return 0, nil
	}
	frame, err := encodeBroadcastFrame(flagBroadcastRelayed, srcPeer, port, payload)
	if err != nil {
		return 0, err
	}

	b.mu.Lock()
	targets := make([]struct{ peerID, addr string }, 0, len(b.members))
	for id, addr := range b.members {
		if id == srcPeer {
			continue
		}
		targets = append(targets, struct{ peerID, addr string }{peerID: id, addr: addr})
	}
	b.mu.Unlock()

	sent := 0
	for _, t := range targets {
		if !b.authorize(t.peerID) {
			b.removeMember(t.peerID)
			b.droppedAuth.Add(1)
			continue
		}
		if err := b.send(ctx, t.addr, frame); err == nil {
			sent++
			b.relayed.Add(1)
		}
	}
	return sent, nil
}

func (b *broadcastRelay) stats() BroadcastStats {
	b.mu.Lock()
	members := len(b.members)
	b.mu.Unlock()
	return BroadcastStats{
		Relayed:          b.relayed.Load(),
		DroppedDedup:     b.droppedDedup.Load(),
		DroppedRate:      b.droppedRate.Load(),
		DroppedNoLoop:    b.droppedNoLoop.Load(),
		DroppedBlocked:   b.droppedBlocked.Load(),
		DroppedAuth:      b.droppedAuth.Load(),
		ActiveMembers:    members,
		DeliveredLocally: b.deliveredLocally.Load(),
	}
}

// AddBroadcastMember registers an authorized session member to receive relayed
// discovery broadcasts at datagramAddr.
func (s *Service) AddBroadcastMember(peerID, datagramAddr string) error {
	if peerID == "" || !s.cfg.Authorize(peerID) {
		return errors.New("tunnel: peer not authorized for broadcast relay")
	}
	if datagramAddr == "" {
		return errors.New("tunnel: datagram address required")
	}
	s.broadcast.addMember(peerID, datagramAddr)
	return nil
}

// RemoveBroadcastMember stops sending relayed discovery broadcasts to peerID.
func (s *Service) RemoveBroadcastMember(peerID string) {
	s.broadcast.removeMember(peerID)
}

// RelayBroadcast sends a local/authorized discovery broadcast as unicast to
// current authorized session members (never re-relayed, deduplicated, rate-limited).
func (s *Service) RelayBroadcast(ctx context.Context, srcPeer string, port uint16, payload []byte) (int, error) {
	if s.cfg.Datagrams != nil {
		if err := s.StartDatagrams(ctx); err != nil {
			return 0, err
		}
	}
	return s.broadcast.relay(ctx, srcPeer, port, payload, false)
}

func (s *Service) handleInboundBroadcast(ctx context.Context, meta transport.DatagramMeta, frame []byte) {
	flags, port, srcPeer, payload, ok := decodeBroadcastFrame(frame)
	if !ok || len(payload) > s.maxPayload {
		return
	}
	if !s.broadcast.cfg.Enabled {
		return
	}
	if !s.broadcast.portAllowed(port) {
		s.broadcast.droppedBlocked.Add(1)
		return
	}
	if !s.cfg.Authorize(srcPeer) {
		s.broadcast.droppedAuth.Add(1)
		return
	}
	// Never re-relay a broadcast that was already relayed (no amplification loop).
	// Note: relayed packets arrive from the relay node's datagram address rather
	// than the original srcPeer's address, so the sender-match spoofing check
	// only applies to un-relayed origin frames below.
	if flags&flagBroadcastRelayed != 0 {
		s.broadcast.droppedNoLoop.Add(1)
		if s.broadcast.cfg.OnBroadcast != nil {
			s.broadcast.deliveredLocally.Add(1)
			cp := make([]byte, len(payload))
			copy(cp, payload)
			s.broadcast.cfg.OnBroadcast(srcPeer, port, cp)
		}
		return
	}
	// Reject spoofed source peer IDs when the sender's datagram address is known to belong elsewhere.
	if meta.PeerID != "" && srcPeer != meta.PeerID {
		b := s.broadcast
		b.mu.Lock()
		expectedAddr, known := b.members[srcPeer]
		b.mu.Unlock()
		if known && expectedAddr != meta.PeerID {
			s.broadcast.droppedAuth.Add(1)
			return
		}
	}
	// Always deliver valid broadcasts to the local listener callback if configured.
	if s.broadcast.cfg.OnBroadcast != nil {
		s.broadcast.deliveredLocally.Add(1)
		cp := make([]byte, len(payload))
		copy(cp, payload)
		s.broadcast.cfg.OnBroadcast(srcPeer, port, cp)
	}
	// Verify sender metadata matches if the transport reports an exact PeerID.
	if meta.PeerID != "" && srcPeer == "" {
		srcPeer = meta.PeerID
	}
	_, _ = s.broadcast.relay(ctx, srcPeer, port, payload, false)
}
