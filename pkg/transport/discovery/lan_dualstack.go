package discovery

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"sort"
	"sync"
	"time"
)

// DefaultIPv6MulticastAddr is the link-local all-nodes IPv6 multicast group on Salp's LAN discovery port.
const DefaultIPv6MulticastAddr = "[ff02::1]:17913"

// DualStackLANConfig configures dual-stack IPv4 broadcast + IPv6 link-local multicast discovery.
type DualStackLANConfig struct {
	PeerID            string
	AdvertiseAddrs    []string
	IPv4ListenAddr    string
	IPv4BroadcastAddr string
	IPv6ListenAddr    string
	IPv6MulticastAddr string
	Targets           []string
	Interval          time.Duration
	OnPeer            func(addr string)
	OnPeers           func(peers []string)
}

type dualStackBeacon struct {
	Kind      string   `json:"kind"`
	PeerID    string   `json:"peer_id"`
	Endpoints []string `json:"endpoints"`
	Timestamp int64    `json:"timestamp"`
}

// DualStackLANDiscovery discovers local peers continuously over both IPv4 UDP
// broadcast and IPv6 link-local multicast ([ff02::1]:17913).
type DualStackLANDiscovery struct {
	cfg   DualStackLANConfig
	conn4 *net.UDPConn
	conn6 *net.UDPConn

	mu    sync.Mutex
	peers map[string]struct{}
	seen  map[string]time.Time
	stop  chan struct{}
	once  sync.Once
	wg    sync.WaitGroup
}

// NewDualStackLANDiscovery opens IPv4 and (when available on the host) IPv6 UDP sockets.
func NewDualStackLANDiscovery(cfg DualStackLANConfig) (*DualStackLANDiscovery, error) {
	if cfg.PeerID == "" {
		return nil, errors.New("discovery: peer id required")
	}
	if cfg.IPv4ListenAddr == "" {
		cfg.IPv4ListenAddr = "0.0.0.0:0"
	}
	if cfg.IPv4BroadcastAddr == "" {
		cfg.IPv4BroadcastAddr = "255.255.255.255:17913"
	}
	if cfg.IPv6ListenAddr == "" {
		cfg.IPv6ListenAddr = "[::]:0"
	}
	if cfg.IPv6MulticastAddr == "" {
		cfg.IPv6MulticastAddr = DefaultIPv6MulticastAddr
	}
	if cfg.Interval <= 0 {
		cfg.Interval = 3 * time.Second
	}

	var c4, c6 *net.UDPConn
	if a4, err := net.ResolveUDPAddr("udp4", cfg.IPv4ListenAddr); err == nil {
		c4, _ = net.ListenUDP("udp4", a4)
	}
	if a6, err := net.ResolveUDPAddr("udp6", cfg.IPv6ListenAddr); err == nil {
		c6, _ = net.ListenUDP("udp6", a6)
	}
	if c4 == nil && c6 == nil {
		return nil, errors.New("discovery: neither udp4 nor udp6 socket could be bound")
	}
	return &DualStackLANDiscovery{
		cfg:   cfg,
		conn4: c4,
		conn6: c6,
		peers: make(map[string]struct{}),
		seen:  make(map[string]time.Time),
		stop:  make(chan struct{}),
	}, nil
}

// LocalAddrs returns bound UDPv4/UDPv6 socket addresses.
func (d *DualStackLANDiscovery) LocalAddrs() []string {
	var out []string
	if d.conn4 != nil {
		out = append(out, d.conn4.LocalAddr().String())
	}
	if d.conn6 != nil {
		out = append(out, d.conn6.LocalAddr().String())
	}
	return out
}

// Peers returns sorted discovered peer endpoints.
func (d *DualStackLANDiscovery) Peers() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make([]string, 0, len(d.peers))
	for p := range d.peers {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

// Start runs background dual-stack listen and periodic beacon loops.
func (d *DualStackLANDiscovery) Start(ctx context.Context) error {
	if d.conn4 != nil {
		d.wg.Add(1)
		go func() {
			defer d.wg.Done()
			d.readConnLoop(ctx, d.conn4)
		}()
	}
	if d.conn6 != nil {
		d.wg.Add(1)
		go func() {
			defer d.wg.Done()
			d.readConnLoop(ctx, d.conn6)
		}()
	}
	d.wg.Add(1)
	go func() {
		defer d.wg.Done()
		d.beaconLoop(ctx)
	}()
	return nil
}

// Close closes active sockets and waits for worker goroutines.
func (d *DualStackLANDiscovery) Close() error {
	d.once.Do(func() {
		close(d.stop)
		if d.conn4 != nil {
			_ = d.conn4.Close()
		}
		if d.conn6 != nil {
			_ = d.conn6.Close()
		}
	})
	d.wg.Wait()
	return nil
}

func (d *DualStackLANDiscovery) readConnLoop(ctx context.Context, conn *net.UDPConn) {
	buf := make([]byte, 4096)
	for {
		select {
		case <-ctx.Done():
			return
		case <-d.stop:
			return
		default:
		}
		_ = conn.SetReadDeadline(time.Now().Add(400 * time.Millisecond))
		n, from, err := conn.ReadFromUDP(buf)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			return
		}
		var b dualStackBeacon
		if err := json.Unmarshal(buf[:n], &b); err != nil || b.Kind != "salp-lan-ds-v2" {
			continue
		}
		if b.PeerID == "" || b.PeerID == d.cfg.PeerID {
			continue
		}
		if time.Since(time.Unix(b.Timestamp, 0)).Abs() > 45*time.Second {
			continue
		}
		endpoints := b.Endpoints
		if len(endpoints) == 0 && from != nil {
			endpoints = []string{from.String()}
		}

		var newlyAdded []string
		var snapshot []string
		d.mu.Lock()
		now := time.Now()
		for _, ep := range endpoints {
			if ep == "" {
				continue
			}
			resolved := resolveBeaconEndpoint(ep, from)
			if resolved == "" {
				continue
			}
			if _, ok := d.peers[resolved]; !ok {
				d.peers[resolved] = struct{}{}
				newlyAdded = append(newlyAdded, resolved)
			}
			d.seen[resolved] = now
		}
		if len(newlyAdded) > 0 {
			snapshot = make([]string, 0, len(d.peers))
			for p := range d.peers {
				snapshot = append(snapshot, p)
			}
			sort.Strings(snapshot)
		}
		d.mu.Unlock()

		for _, ep := range newlyAdded {
			if d.cfg.OnPeer != nil {
				d.cfg.OnPeer(ep)
			}
		}
		if len(newlyAdded) > 0 && d.cfg.OnPeers != nil {
			d.cfg.OnPeers(snapshot)
		}
	}
}

func resolveBeaconEndpoint(ep string, from *net.UDPAddr) string {
	host, port, err := net.SplitHostPort(ep)
	if err != nil {
		return ep
	}
	if (host == "" || host == "0.0.0.0" || host == "::") && from != nil && from.IP != nil {
		h := from.IP.String()
		if from.Zone != "" && from.IP.IsLinkLocalUnicast() {
			h = fmt.Sprintf("%s%%%s", h, from.Zone)
		}
		return net.JoinHostPort(h, port)
	}
	return ep
}

func (d *DualStackLANDiscovery) beaconLoop(ctx context.Context) {
	ticker := time.NewTicker(d.cfg.Interval)
	defer ticker.Stop()
	step := func() {
		d.sendOnce()
		d.mu.Lock()
		for p, at := range d.seen {
			if time.Since(at) > 5*time.Minute {
				delete(d.seen, p)
				delete(d.peers, p)
			}
		}
		d.mu.Unlock()
	}
	step()
	for {
		select {
		case <-ctx.Done():
			return
		case <-d.stop:
			return
		case <-ticker.C:
			step()
		}
	}
}

func (d *DualStackLANDiscovery) sendOnce() {
	eps := append([]string(nil), d.cfg.AdvertiseAddrs...)
	if len(eps) == 0 {
		eps = d.LocalAddrs()
	}
	raw, err := json.Marshal(dualStackBeacon{
		Kind:      "salp-lan-ds-v2",
		PeerID:    d.cfg.PeerID,
		Endpoints: eps,
		Timestamp: time.Now().Unix(),
	})
	if err != nil {
		return
	}
	targets := append([]string{d.cfg.IPv4BroadcastAddr, d.cfg.IPv6MulticastAddr}, d.cfg.Targets...)
	for _, t := range targets {
		if t == "" {
			continue
		}
		if d.conn6 != nil {
			if a6, err := net.ResolveUDPAddr("udp6", t); err == nil && a6.IP != nil && a6.IP.To4() == nil {
				_, _ = d.conn6.WriteToUDP(raw, a6)
				continue
			}
		}
		if d.conn4 != nil {
			if a4, err := net.ResolveUDPAddr("udp4", t); err == nil && a4.IP != nil && a4.IP.To4() != nil {
				_, _ = d.conn4.WriteToUDP(raw, a4)
			}
		}
	}
}
