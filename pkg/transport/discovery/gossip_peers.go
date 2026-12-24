package discovery

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"sync"
	"time"
)

// GossipProtocolID is the stream protocol used to exchange peer lists.
const GossipProtocolID = "/salp/discovery/1.0"

// GossipMessage is one peer-list exchange frame.
type GossipMessage struct {
	PeerID string   `json:"peer_id"`
	Peers  []string `json:"peers"`
}

// GossipPeers maintains a bounded, deduplicated set of known peer addresses
// and exchanges it with connected peers.
type GossipPeers struct {
	mu      sync.Mutex
	self    string
	max     int
	peers   map[string]time.Time
	onNew   func(peer string)
	seenMsg map[string]int64
}

// NewGossipPeers creates a peer gossip store. max caps the peer set size.
func NewGossipPeers(selfID string, max int, onNew func(peer string)) *GossipPeers {
	if max <= 0 {
		max = 256
	}
	return &GossipPeers{
		self:    selfID,
		max:     max,
		peers:   make(map[string]time.Time),
		onNew:   onNew,
		seenMsg: make(map[string]int64),
	}
}

// Add merges a peer address into the set and reports whether it was new.
func (g *GossipPeers) Add(peer string) bool {
	if peer == "" || peer == g.self {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if _, ok := g.peers[peer]; ok {
		g.peers[peer] = time.Now()
		return false
	}
	if len(g.peers) >= g.max {
		return false
	}
	g.peers[peer] = time.Now()
	fn := g.onNew
	g.mu.Unlock()
	if fn != nil {
		fn(peer)
	}
	g.mu.Lock()
	return true
}

// Peers returns a snapshot of known peers.
func (g *GossipPeers) Peers() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make([]string, 0, len(g.peers))
	for p := range g.peers {
		out = append(out, p)
	}
	return out
}

// Merge merges a peer list and returns newly added peers.
func (g *GossipPeers) Merge(peers []string) []string {
	var added []string
	for _, p := range peers {
		if g.Add(p) {
			added = append(added, p)
		}
	}
	return added
}

// Message builds a gossip frame containing the current peer set.
func (g *GossipPeers) Message() ([]byte, error) {
	msg := GossipMessage{PeerID: g.self, Peers: g.Peers()}
	raw, err := json.Marshal(msg)
	if err != nil {
		return nil, err
	}
	return append(raw, '\n'), nil
}

// HandleConn reads one gossip frame from conn, merges it, and replies with
// the local peer set. Anti-replay is enforced by dropping identical frames
// from the same peer within a short window.
// HandleConn reads one gossip frame from conn, merges it, and replies with
// the local peer set. authenticatedPeerID, when non-empty, is the identity
// the transport already verified for this connection; a self-reported peer id
// that disagrees is overridden with it (SALP-L21).
func (g *GossipPeers) HandleConn(ctx context.Context, conn net.Conn, authenticatedPeerID string) error {
	if conn == nil {
		return errors.New("discovery: nil gossip connection")
	}
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	r := bufio.NewReaderSize(io.LimitReader(conn, 64*1024), 64*1024)
	line, err := r.ReadBytes('\n')
	if err != nil {
		return err
	}
	var msg GossipMessage
	if err := json.Unmarshal(line, &msg); err != nil {
		return err
	}
	if authenticatedPeerID != "" && msg.PeerID != authenticatedPeerID {
		msg.PeerID = authenticatedPeerID
	}
	if msg.PeerID == "" || msg.PeerID == g.self {
		return errors.New("discovery: invalid gossip sender")
	}
	now := time.Now().Unix()
	g.mu.Lock()
	if last, ok := g.seenMsg[msg.PeerID]; ok && now-last < 1 {
		g.mu.Unlock()
		return nil
	}
	g.seenMsg[msg.PeerID] = now
	// SALP-L21: bound the anti-replay table; prune entries outside a minute.
	if len(g.seenMsg) > 1024 {
		for k, v := range g.seenMsg {
			if now-v > 60 {
				delete(g.seenMsg, k)
			}
		}
	}
	g.mu.Unlock()
	g.Merge(msg.Peers)
	reply, err := g.Message()
	if err != nil {
		return err
	}
	_, err = conn.Write(reply)
	return err
}
