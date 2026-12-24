// Package discovery implements runtime LAN and gossip peer discovery for the
// Salp global overlay network.
package discovery

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"sync"
	"time"
)

// LANConfig configures UDP LAN discovery.
type LANConfig struct {
	// PeerID is the local node identifier, used to ignore self beacons.
	PeerID string
	// ListenAddr is the local UDP bind address. Default 0.0.0.0:0.
	ListenAddr string
	// BroadcastAddr is where beacons are sent. Default 255.255.255.255:17913.
	BroadcastAddr string
	// Targets are additional unicast beacon destinations.
	Targets []string
	// Interval between beacons. Default 3s.
	Interval time.Duration
	// OnPeer is called when a new peer address is discovered.
	OnPeer func(addr string)
	// OnPeers is called with a merged peer set on each beacon round.
	OnPeers func(peers []string)
}

type lanBeacon struct {
	Kind       string `json:"kind"`
	PeerID     string `json:"peer_id"`
	ListenAddr string `json:"listen_addr"`
	Timestamp  int64  `json:"timestamp"`
}

// LANDiscovery periodically broadcasts and listens for local-network beacons.
type LANDiscovery struct {
	cfg  LANConfig
	conn *net.UDPConn

	mu    sync.Mutex
	peers map[string]struct{}
	seen  map[string]time.Time
	stop  chan struct{}
	once  sync.Once
	wg    sync.WaitGroup
}

// NewLANDiscovery binds the UDP socket and prepares periodic discovery.
func NewLANDiscovery(cfg LANConfig) (*LANDiscovery, error) {
	if cfg.PeerID == "" {
		return nil, errors.New("discovery: peer id required")
	}
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = "0.0.0.0:0"
	}
	if cfg.BroadcastAddr == "" {
		cfg.BroadcastAddr = "255.255.255.255:17913"
	}
	if cfg.Interval <= 0 {
		cfg.Interval = 3 * time.Second
	}
	addr, err := net.ResolveUDPAddr("udp4", cfg.ListenAddr)
	if err != nil {
		return nil, err
	}
	conn, err := net.ListenUDP("udp4", addr)
	if err != nil {
		return nil, err
	}
	return &LANDiscovery{
		cfg:   cfg,
		conn:  conn,
		peers: make(map[string]struct{}),
		seen:  make(map[string]time.Time),
		stop:  make(chan struct{}),
	}, nil
}

// LocalAddr returns the actual bound UDP address.
func (d *LANDiscovery) LocalAddr() string { return d.conn.LocalAddr().String() }

// Peers returns a snapshot of currently discovered peer addresses.
func (d *LANDiscovery) Peers() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make([]string, 0, len(d.peers))
	for p := range d.peers {
		out = append(out, p)
	}
	return out
}

// Start runs listen and beacon loops until ctx is cancelled or Close is called.
func (d *LANDiscovery) Start(ctx context.Context) error {
	d.wg.Add(2)
	go func() {
		defer d.wg.Done()
		d.listenLoop(ctx)
	}()
	go func() {
		defer d.wg.Done()
		d.beaconLoop(ctx)
	}()
	return nil
}

// Close releases the UDP socket and stops the loops.
func (d *LANDiscovery) Close() error {
	var err error
	d.once.Do(func() {
		close(d.stop)
		err = d.conn.Close()
	})
	d.wg.Wait()
	return err
}

// unspecifiedBeaconAddr reports whether a beacon address string binds only to
// unspecified hosts (0.0.0.0 / ::), which carry no reachable endpoint.
func unspecifiedBeaconAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsUnspecified()
}

func (d *LANDiscovery) listenLoop(ctx context.Context) {
	buf := make([]byte, 4096)
	for {
		select {
		case <-ctx.Done():
			return
		case <-d.stop:
			return
		default:
		}
		_ = d.conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		n, from, err := d.conn.ReadFromUDP(buf)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			return
		}
		var b lanBeacon
		if err := json.Unmarshal(buf[:n], &b); err != nil || b.Kind != "salp-lan-beacon" {
			continue
		}
		if b.PeerID == "" || b.PeerID == d.cfg.PeerID {
			continue
		}
		if time.Since(time.Unix(b.Timestamp, 0)).Abs() > 30*time.Second {
			continue
		}
		addr := b.ListenAddr
		// SALP-L20: an unspecified beacon address carries no usable endpoint;
		// fall back to the observed source like the empty case.
		if addr == "" || unspecifiedBeaconAddr(addr) {
			addr = from.String()
		}
		d.mu.Lock()
		first := false
		if _, ok := d.peers[addr]; !ok {
			d.peers[addr] = struct{}{}
			first = true
		}
		d.seen[addr] = time.Now()
		peers := make([]string, 0, len(d.peers))
		for p := range d.peers {
			peers = append(peers, p)
		}
		d.mu.Unlock()
		if first && d.cfg.OnPeer != nil {
			d.cfg.OnPeer(addr)
		}
		if first && d.cfg.OnPeers != nil {
			d.cfg.OnPeers(peers)
		}
	}
}

func (d *LANDiscovery) beaconLoop(ctx context.Context) {
	ticker := time.NewTicker(d.cfg.Interval)
	defer ticker.Stop()
	send := func() {
		if err := d.sendBeacon(); err != nil {
			return
		}
		// Opportunistically expire stale peers older than 5 minutes.
		d.mu.Lock()
		for p, at := range d.seen {
			if time.Since(at) > 5*time.Minute {
				delete(d.seen, p)
				delete(d.peers, p)
			}
		}
		d.mu.Unlock()
	}
	send()
	for {
		select {
		case <-ctx.Done():
			return
		case <-d.stop:
			return
		case <-ticker.C:
			send()
		}
	}
}

func (d *LANDiscovery) sendBeacon() error {
	b := lanBeacon{
		Kind:       "salp-lan-beacon",
		PeerID:     d.cfg.PeerID,
		ListenAddr: d.conn.LocalAddr().String(),
		Timestamp:  time.Now().Unix(),
	}
	raw, err := json.Marshal(b)
	if err != nil {
		return err
	}
	targets := append([]string{d.cfg.BroadcastAddr}, d.cfg.Targets...)
	for _, target := range targets {
		if target == "" {
			continue
		}
		addr, err := net.ResolveUDPAddr("udp4", target)
		if err != nil {
			continue
		}
		_, _ = d.conn.WriteToUDP(raw, addr)
	}
	return nil
}
