package node

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/w3743/salp/pkg/identity"
)

const (
	// PublicGroupGossipPort is the TCP port opened on the shared EasyTier fabric
	// exclusively for public-group member presence gossip. It never grants access
	// to private overlay networks.
	PublicGroupGossipPort uint16 = 8810

	publicGroupGossipKind    = "salp-public-group-v1"
	publicGroupMaxPeers      = 512
	publicGroupMaxFrameBytes = 64 * 1024
	publicGroupPeerTTL       = 10 * time.Minute
	publicGroupMaxSkew       = 2 * time.Minute
	publicGroupGossipFanout  = 4
	publicGroupSyncInterval  = 15 * time.Second
)

type publicPeerEntry struct {
	PeerID     string               `json:"peer_id"`
	FabricIPv4 string               `json:"fabric_ipv4"`
	AccountID  string               `json:"account_id,omitempty"`
	DeviceCert *identity.DeviceCert `json:"device_cert,omitempty"`
	SeenAt     int64                `json:"seen_at"`
}

type publicGroupFrame struct {
	Kind       string               `json:"kind"`
	PeerID     string               `json:"peer_id"`
	FabricIPv4 string               `json:"fabric_ipv4"`
	AccountID  string               `json:"account_id,omitempty"`
	DeviceCert *identity.DeviceCert `json:"device_cert,omitempty"`
	Peers      []publicPeerEntry    `json:"peers,omitempty"`
}

// publicRoster tracks devices known to be present in the shared public group.
// It is intentionally separate from private membership and authorization state.
type publicRoster struct {
	mu       sync.Mutex
	selfID   string
	selfIPv4 string
	selfCert *identity.DeviceCert
	port     uint16
	peers    map[string]publicPeerEntry
	onChange func(members []string)
}

func newPublicRoster(selfID, selfIPv4 string, port uint16, onChange func([]string)) *publicRoster {
	if port == 0 {
		port = PublicGroupGossipPort
	}
	return &publicRoster{
		selfID:   selfID,
		selfIPv4: selfIPv4,
		port:     port,
		peers:    make(map[string]publicPeerEntry),
		onChange: onChange,
	}
}

func (r *publicRoster) setSelfIPv4(ip string) {
	r.mu.Lock()
	r.selfIPv4 = ip
	r.mu.Unlock()
}

func (r *publicRoster) setSelfCert(cert *identity.DeviceCert) {
	r.mu.Lock()
	r.selfCert = cert
	r.mu.Unlock()
}

func verifiedAccountID(peerID string, cert *identity.DeviceCert, now time.Time) (string, *identity.DeviceCert) {
	if cert == nil || cert.PeerID != peerID {
		return "", nil
	}
	if err := identity.VerifyDeviceCert(cert, nil, now); err != nil {
		return "", nil
	}
	c := *cert
	return c.AccountID, &c
}

func (r *publicRoster) merge(now time.Time, entries ...publicPeerEntry) bool {
	if r == nil {
		return false
	}
	nowUnix := now.Unix()
	changed := false
	var snapshot []string
	var cb func([]string)

	r.mu.Lock()
	// Prune expired peers first.
	for id, e := range r.peers {
		if nowUnix-e.SeenAt > int64(publicGroupPeerTTL.Seconds()) {
			delete(r.peers, id)
			changed = true
		}
	}
	for _, e := range entries {
		id := strings.TrimSpace(e.PeerID)
		if id == "" || len(id) > 128 || id == r.selfID {
			continue
		}
		if e.SeenAt <= 0 {
			continue
		}
		// Reject stale or far-future timestamps.
		if nowUnix-e.SeenAt > int64(publicGroupPeerTTL.Seconds()) || e.SeenAt-nowUnix > int64(publicGroupMaxSkew.Seconds()) {
			continue
		}
		ipStr := ""
		if e.FabricIPv4 != "" {
			if addr, err := fabricAddr(strings.TrimSpace(e.FabricIPv4)); err == nil {
				ipStr = addr.String()
			}
		}
		accID, cert := verifiedAccountID(id, e.DeviceCert, now)
		prev, exists := r.peers[id]
		if !exists {
			if len(r.peers) >= publicGroupMaxPeers {
				continue
			}
			r.peers[id] = publicPeerEntry{PeerID: id, FabricIPv4: ipStr, AccountID: accID, DeviceCert: cert, SeenAt: e.SeenAt}
			changed = true
			continue
		}
		if e.SeenAt > prev.SeenAt || (prev.FabricIPv4 == "" && ipStr != "") || (prev.AccountID == "" && accID != "") {
			if ipStr == "" {
				ipStr = prev.FabricIPv4
			}
			if accID == "" {
				accID, cert = prev.AccountID, prev.DeviceCert
			}
			r.peers[id] = publicPeerEntry{PeerID: id, FabricIPv4: ipStr, AccountID: accID, DeviceCert: cert, SeenAt: max(e.SeenAt, prev.SeenAt)}
			if prev.FabricIPv4 != ipStr || prev.AccountID != accID {
				changed = true
			}
		}
	}
	if changed && r.onChange != nil {
		cb = r.onChange
		snapshot = r.memberIDsLocked()
	}
	r.mu.Unlock()

	if cb != nil {
		cb(snapshot)
	}
	return changed
}

func (r *publicRoster) memberIDsLocked() []string {
	out := make([]string, 0, len(r.peers)+1)
	if r.selfID != "" {
		out = append(out, r.selfID)
	}
	for id := range r.peers {
		if id != r.selfID {
			out = append(out, id)
		}
	}
	sort.Strings(out)
	return out
}

func (r *publicRoster) memberIDs() []string {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.memberIDsLocked()
}

func (r *publicRoster) buildFrame(now time.Time) publicGroupFrame {
	r.mu.Lock()
	defer r.mu.Unlock()
	nowUnix := now.Unix()
	list := make([]publicPeerEntry, 0, len(r.peers)+1)
	if r.selfID != "" {
		accID, cert := verifiedAccountID(r.selfID, r.selfCert, now)
		list = append(list, publicPeerEntry{
			PeerID:     r.selfID,
			FabricIPv4: r.selfIPv4,
			AccountID:  accID,
			DeviceCert: cert,
			SeenAt:     nowUnix,
		})
	}
	for _, e := range r.peers {
		if nowUnix-e.SeenAt <= int64(publicGroupPeerTTL.Seconds()) {
			list = append(list, e)
		}
	}
	accID, cert := verifiedAccountID(r.selfID, r.selfCert, now)
	return publicGroupFrame{
		Kind:       publicGroupGossipKind,
		PeerID:     r.selfID,
		FabricIPv4: r.selfIPv4,
		AccountID:  accID,
		DeviceCert: cert,
		Peers:      list,
	}
}

func (r *publicRoster) pickTargets(maxCount int) []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	if maxCount <= 0 {
		return nil
	}
	addrs := make([]string, 0, len(r.peers))
	for _, e := range r.peers {
		if e.FabricIPv4 == "" || e.FabricIPv4 == r.selfIPv4 {
			continue
		}
		addrs = append(addrs, net.JoinHostPort(e.FabricIPv4, strconv.Itoa(int(r.port))))
	}
	if len(addrs) <= maxCount {
		return addrs
	}
	rand.Shuffle(len(addrs), func(i, j int) { addrs[i], addrs[j] = addrs[j], addrs[i] })
	return addrs[:maxCount]
}

func readPublicGroupFrame(conn net.Conn) (publicGroupFrame, error) {
	var frame publicGroupFrame
	rd := bufio.NewReaderSize(io.LimitReader(conn, publicGroupMaxFrameBytes), publicGroupMaxFrameBytes)
	line, err := rd.ReadBytes('\n')
	if err != nil {
		return frame, err
	}
	if err := json.Unmarshal(line, &frame); err != nil {
		return frame, err
	}
	return frame, nil
}

func writePublicGroupFrame(conn net.Conn, frame publicGroupFrame) error {
	raw, err := json.Marshal(frame)
	if err != nil {
		return err
	}
	if len(raw)+1 > publicGroupMaxFrameBytes {
		// Truncate peer list if ever exceeding frame cap.
		frame.Peers = nil
		raw, err = json.Marshal(frame)
		if err != nil {
			return err
		}
	}
	_, err = conn.Write(append(raw, '\n'))
	return err
}

func (r *publicRoster) handleConn(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
	in, err := readPublicGroupFrame(conn)
	if err != nil || in.Kind != publicGroupGossipKind || in.PeerID == "" || in.PeerID == r.selfID {
		return
	}
	now := time.Now()
	entries := make([]publicPeerEntry, 0, len(in.Peers)+1)
	entries = append(entries, publicPeerEntry{PeerID: in.PeerID, FabricIPv4: in.FabricIPv4, AccountID: in.AccountID, DeviceCert: in.DeviceCert, SeenAt: now.Unix()})
	entries = append(entries, in.Peers...)
	r.merge(now, entries...)
	_ = writePublicGroupFrame(conn, r.buildFrame(now))
}

func (r *publicRoster) exchangeWith(ctx context.Context, dial func(context.Context, string) (net.Conn, error), addr string) error {
	dctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	conn, err := dial(dctx, addr)
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
	now := time.Now()
	if err := writePublicGroupFrame(conn, r.buildFrame(now)); err != nil {
		return err
	}
	in, err := readPublicGroupFrame(conn)
	if err != nil || in.Kind != publicGroupGossipKind || in.PeerID == "" || in.PeerID == r.selfID {
		return err
	}
	entries := make([]publicPeerEntry, 0, len(in.Peers)+1)
	entries = append(entries, publicPeerEntry{PeerID: in.PeerID, FabricIPv4: in.FabricIPv4, AccountID: in.AccountID, DeviceCert: in.DeviceCert, SeenAt: time.Now().Unix()})
	entries = append(entries, in.Peers...)
	r.merge(time.Now(), entries...)
	return nil
}

// parsePublicGroupSeeds parses optional virtual fabric IPv4 seeds (100.64.0.0/10)
// from SALP_PUBLIC_GROUP_SEEDS (comma-separated, optional :port).
func parsePublicGroupSeeds(raw string, defaultPort uint16) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	var out []string
	seen := map[string]bool{}
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		host, port := part, strconv.Itoa(int(defaultPort))
		if ap, err := netip.ParseAddrPort(part); err == nil {
			host = ap.Addr().String()
			port = strconv.Itoa(int(ap.Port()))
		}
		if _, err := fabricAddr(host); err != nil {
			continue
		}
		ep := net.JoinHostPort(host, port)
		if !seen[ep] {
			seen[ep] = true
			out = append(out, ep)
		}
	}
	return out
}

func (d *Node) startPublicGroupGossipLoop(ctx context.Context) {
	d.privateMu.Lock()
	fabric := d.fabric
	d.initPublicRosterLocked()
	roster := d.publicRoster
	d.privateMu.Unlock()
	if fabric == nil || roster == nil {
		return
	}
	if d.ensurePublicGroup != nil {
		d.ensurePublicGroup(roster.memberIDs()...)
	}
	ln, err := fabric.Listen(ctx, PublicGroupGossipPort)
	if err == nil && ln != nil {
		d.privateMu.Lock()
		d.publicGossipLn = ln
		d.privateMu.Unlock()
		go func() {
			defer ln.Close()
			for {
				conn, err := ln.Accept()
				if err != nil {
					if ctx.Err() != nil {
						return
					}
					return
				}
				go roster.handleConn(conn)
			}
		}()
	}
	seeds := parsePublicGroupSeeds(os.Getenv("SALP_PUBLIC_GROUP_SEEDS"), PublicGroupGossipPort)
	go func() {
		round := func() {
			targets := append([]string(nil), seeds...)
			seen := make(map[string]bool, len(targets))
			for _, t := range targets {
				seen[t] = true
			}
			for _, t := range roster.pickTargets(publicGroupGossipFanout) {
				if !seen[t] {
					seen[t] = true
					targets = append(targets, t)
				}
			}
			for _, addr := range targets {
				if ctx.Err() != nil {
					return
				}
				_ = roster.exchangeWith(ctx, fabric.Dial, addr)
			}
		}
		round()
		ticker := time.NewTicker(jitteredSync(publicGroupSyncInterval))
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				round()
				ticker.Reset(jitteredSync(publicGroupSyncInterval))
			}
		}
	}()
}

// initPublicRosterLocked expects privateMu to be held.
func (d *Node) initPublicRosterLocked() {
	_, _, cert := d.account.identityHint()
	if d.publicRoster != nil {
		d.publicRoster.setSelfIPv4(d.fabricIPv4)
		d.publicRoster.setSelfCert(cert)
		return
	}
	peerID := ""
	if d.ident != nil {
		peerID = d.ident.PeerID
	}
	d.publicRoster = newPublicRoster(peerID, d.fabricIPv4, PublicGroupGossipPort, func(members []string) {
		if d.ensurePublicGroup != nil {
			d.ensurePublicGroup(members...)
		}
	})
	d.publicRoster.setSelfCert(cert)
}
