package node

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/w3743/salp/pkg/identity"
	"github.com/w3743/salp/pkg/transport"
	"github.com/w3743/salp/pkg/updater"
)

const (
	// PublicGroupGossipPort is the TCP port opened on the shared EasyTier fabric
	// exclusively for public-group member presence gossip. It never grants access
	// to private overlay networks.
	PublicGroupGossipPort uint16 = 8810

	// PublicGroupLANPort is the UDP port used for zero-config same-subnet LAN
	// presence discovery so peers on the same LAN find each other immediately.
	PublicGroupLANPort uint16 = 17913

	publicGroupGossipKind = "salp-public-group-v1"
	// publicGroupGossipKindV2 carries the account revocation records (SALP
	// #115 follow-up); v1 receivers drop v2 frames via their kind check.
	//
	// v1/v2 compatibility window — REPORT-4 F10 sunset registration:
	// REPORT-2 M8-item3 promised v1 parse compatibility "for one version".
	// The v2 kinds were introduced by #138/#140 (M8 revocation propagation,
	// 2026-12-28, v0.0.12-7x era) and the fleet baseline is now well past
	// that (v0.0.12-84). The v1 acceptance at the receiver sites is a fuse:
	// pre-v2 binaries send these exact v1 kind strings (verified on
	// v0.0.11) and old binaries do reappear on this fleet (the C3743
	// Downloads precedent), while the unknown-kind rejection paths are
	// silent — dropping v1 acceptance without logging would turn an
	// old-binary encounter into invisible roster loss. Sunset condition for
	// the removal PR: (1) add logging to the unknown-kind paths, (2) drop
	// the v1 kinds in the same PR, (3) at least 7 days since this
	// registration with no old-binary encounter observed. The same window
	// covers publicGroupLANKind.
	publicGroupGossipKindV2      = "salp-public-group-v2"
	publicGroupLANKind           = "salp-public-lan-v1"
	publicGroupLANKindV2         = "salp-public-lan-v2"
	publicGroupMaxPeers          = 512
	publicGroupMaxFrameBytes     = 64 * 1024
	publicGroupMaxChatFrameBytes = 4 << 20
	publicGroupMaxConns          = 32
	publicGroupAcceptRetryDelay  = 2 * time.Second
	publicGroupLANMaxBytes       = 2048
	publicGroupPeerTTL           = 10 * time.Minute
	publicGroupOnlineWindow      = 2 * time.Minute
	publicGroupMaxSkew           = 2 * time.Minute
	publicGroupGossipFanout      = 4
	publicGroupRouteFanout       = 16
	publicGroupSyncInterval      = 15 * time.Second
	publicGroupLANInterval       = 3 * time.Second
)

type publicPeerEntry struct {
	PeerID     string               `json:"peer_id"`
	FabricIPv4 string               `json:"fabric_ipv4"`
	LANAddr    string               `json:"-"`
	AccountID  string               `json:"account_id,omitempty"`
	DeviceCert *identity.DeviceCert `json:"device_cert,omitempty"`
	SeenAt     int64                `json:"seen_at"`
	// FabricPort is the peer's overlay listen port so on-demand dialers can
	// form peer-id@ip:port pins (SALP #107 follow-up fleet acceptance).
	FabricPort uint16 `json:"fabric_port,omitempty"`
	// Trusted marks entries observed directly over a signature-verified
	// frame or beacon (SALP-M5); untrusted entries are discovery-only.
	Trusted bool `json:"trusted,omitempty"`
	// SenderKey is the base64 raw-url Ed25519 public key that signed the
	// observation carrying this entry; empty for legacy unsigned entries.
	SenderKey string `json:"sender_key,omitempty"`
}

type publicPeerSnapshot struct {
	PeerID     string `json:"peer_id"`
	FabricIPv4 string `json:"fabric_ipv4,omitempty"`
	FabricPort uint16 `json:"fabric_port,omitempty"`
	LANAddr    string `json:"lan_addr,omitempty"`
	AccountID  string `json:"account_id,omitempty"`
	Online     bool   `json:"online"`
	SeenAt     int64  `json:"seen_at,omitempty"`
	Trusted    bool   `json:"trusted,omitempty"`
}

type publicLANBeacon struct {
	Kind       string               `json:"kind"`
	PeerID     string               `json:"peer_id"`
	FabricIPv4 string               `json:"fabric_ipv4,omitempty"`
	AccountID  string               `json:"account_id,omitempty"`
	DeviceCert *identity.DeviceCert `json:"device_cert,omitempty"`
	SentAt     int64                `json:"sent_at"`
	// FabricPort is the sender's overlay listen port (SALP #107 follow-up).
	FabricPort uint16 `json:"fabric_port,omitempty"`
	// SenderPub and Sig carry the SALP-M5 signature: Sig signs the canonical
	// frame bytes (Sig field zeroed) under the salp-public-frame-v1 domain;
	// receivers verify Sig against SenderPub and PeerID derived from it.
	SenderPub string `json:"sender_pub,omitempty"`
	Sig       string `json:"sig,omitempty"`
	// Revocations carries this account's device revocation records so they
	// propagate with the account (SALP #115 follow-up); records are
	// account-root signed and verified by the receiver independently.
	Revocations []identity.DeviceRevocation `json:"revocations,omitempty"`
}

type publicGroupFrame struct {
	Kind       string               `json:"kind"`
	PeerID     string               `json:"peer_id"`
	FabricIPv4 string               `json:"fabric_ipv4"`
	AccountID  string               `json:"account_id,omitempty"`
	DeviceCert *identity.DeviceCert `json:"device_cert,omitempty"`
	Peers      []publicPeerEntry    `json:"peers,omitempty"`
	// FabricPort is the sender's overlay listen port (SALP #107 follow-up).
	FabricPort uint16 `json:"fabric_port,omitempty"`
	// SenderPub and Sig carry the SALP-M5 signature (see publicLANBeacon).
	SenderPub string `json:"sender_pub,omitempty"`
	Sig       string `json:"sig,omitempty"`
	// Revocations carries this account's device revocation records over the
	// LAN beacon as well (SALP #115 follow-up).
	Revocations []identity.DeviceRevocation `json:"revocations,omitempty"`
}

// publicRoster tracks devices known to be present in the shared public group.
// It is intentionally separate from private membership and authorization state.
type publicRoster struct {
	mu       sync.Mutex
	selfID   string
	selfIPv4 string
	selfCert *identity.DeviceCert
	selfKey  *identity.NodeIdentity
	// revokedFn gates account ids on revocation (SALP-M8); nil means no
	// revocation knowledge (legacy/standalone rosters).
	revokedFn func(string) bool
	// selfPort is the local overlay listen port advertised in roster frames.
	selfPort uint16
	// revocationsFn supplies this account's revocation records to gossip
	// senders; onRevocations merges received records into the account store.
	revocationsFn    func() []identity.DeviceRevocation
	onRevocations    func([]identity.DeviceRevocation)
	port             uint16
	peers            map[string]publicPeerEntry
	onChange         func(members []string)
	onUpdateConn     func(firstLine []byte, conn net.Conn)
	onChatFrame      func(firstLine []byte, conn net.Conn)
	onVoiceRoomFrame func(firstLine []byte, conn net.Conn)
}

func (r *publicRoster) setUpdateHandler(fn func(firstLine []byte, conn net.Conn)) {
	r.mu.Lock()
	r.onUpdateConn = fn
	r.mu.Unlock()
}

func (r *publicRoster) setChatHandler(fn func(firstLine []byte, conn net.Conn)) {
	r.mu.Lock()
	r.onChatFrame = fn
	r.mu.Unlock()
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
	defer r.mu.Unlock()
	// Cert refreshes run off the caller's lock path (async), so overlapping
	// refreshes can land out of order: a nil or stale cert must never replace
	// a newer real one. Sequence advances monotonically per account.
	if cert == nil || (r.selfCert != nil && cert.Seq <= r.selfCert.Seq) {
		return
	}
	r.selfCert = cert
}

// setSelfKey wires the node identity used to sign public frames and beacons
// (SALP-M5). Rosters without a key stay unsigned (legacy peers only).
func (r *publicRoster) setSelfKey(ident *identity.NodeIdentity) {
	r.mu.Lock()
	r.selfKey = ident
	r.mu.Unlock()
}

// setSelfPort advertises the local overlay listen port in roster frames so
// on-demand dialers can pin peer-id@ip:port.
func (r *publicRoster) setSelfPort(port uint16) {
	r.mu.Lock()
	r.selfPort = port
	r.mu.Unlock()
}

// setRevokedFn wires the account revocation gate (SALP-M8).
func (r *publicRoster) setRevokedFn(fn func(string) bool) {
	r.mu.Lock()
	r.revokedFn = fn
	r.mu.Unlock()
}

// setRevocationPropagation wires the account-root revocation propagation
// pair (SALP #115 follow-up): the sender side supplies records to attach and
// the receiver side merges verified records into the account store.
func (r *publicRoster) setRevocationPropagation(sender func() []identity.DeviceRevocation, receiver func([]identity.DeviceRevocation)) {
	r.mu.Lock()
	r.revocationsFn = sender
	r.onRevocations = receiver
	r.mu.Unlock()
}

// publicPeerEndpoints returns peer-id@fabric-address pins for trusted roster
// entries so on-demand dialers (drive) can reach members before any mux
// stream exists (SALP #107 follow-up fleet acceptance).
func (r *publicRoster) publicPeerEndpoints() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []string
	for _, e := range r.peers {
		if !e.Trusted || e.FabricIPv4 == "" {
			continue
		}
		addr := e.FabricIPv4
		if e.FabricPort > 0 {
			addr = addr + ":" + strconv.Itoa(int(e.FabricPort))
		}
		out = append(out, e.PeerID+"@"+addr)
	}
	return out
}

// applyRemoteRevocations hands received records to the account store when a
// consumer is wired.
func (r *publicRoster) applyRemoteRevocations(recs []identity.DeviceRevocation) {
	if len(recs) == 0 {
		return
	}
	r.mu.Lock()
	fn := r.onRevocations
	r.mu.Unlock()
	if fn == nil {
		log.Printf("SALPDEBUG applyRemoteRevocations: no consumer wired (%d recs)", len(recs))
		return
	}
	fn(recs)
}

const publicFrameSigDomain = "salp-public-frame-v1\x00"

// signPublicFrame signs v (a copy whose Sig field is zeroed) under the frame
// domain and returns the base64 raw-url signature.
func (r *publicRoster) signPublicFrame(sigTarget any) (string, error) {
	if r.selfKey == nil {
		return "", nil
	}
	priv, err := r.selfKey.PrivateKey()
	if err != nil {
		return "", err
	}
	raw, err := json.Marshal(sigTarget)
	if err != nil {
		return "", err
	}
	sig := ed25519.Sign(priv, append([]byte(publicFrameSigDomain), raw...))
	return base64.RawURLEncoding.EncodeToString(sig), nil
}

// verifyPublicFrameSig checks sig over the canonical bytes of v (Sig zeroed
// by the caller's copy) against senderPub, and that senderPub derives peerID.
func verifyPublicFrameSig(senderPubB64, sigB64 string, v any, peerID string) bool {
	if senderPubB64 == "" || sigB64 == "" {
		return false
	}
	pub, err := base64.RawURLEncoding.DecodeString(senderPubB64)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return false
	}
	if identity.PeerIDFromPublic(ed25519.PublicKey(pub)) != peerID {
		return false
	}
	sig, err := base64.RawURLEncoding.DecodeString(sigB64)
	if err != nil {
		return false
	}
	raw, err := json.Marshal(v)
	if err != nil {
		return false
	}
	return ed25519.Verify(ed25519.PublicKey(pub), append([]byte(publicFrameSigDomain), raw...), sig)
}

func verifiedAccountID(peerID string, cert *identity.DeviceCert, now time.Time, revoked func(string) bool) (string, *identity.DeviceCert) {
	if cert == nil || cert.PeerID != peerID {
		return "", nil
	}
	if err := identity.VerifyDeviceCert(cert, nil, now); err != nil {
		return "", nil
	}
	// SALP-M8 read side: a revoked device cert stops carrying its account id.
	if revoked != nil && revoked(cert.PeerID) {
		return "", nil
	}
	c := *cert
	return c.AccountID, &c
}

func (r *publicRoster) merge(now time.Time, entries ...publicPeerEntry) bool {
	changed, _ := r.mergeEntries(now, entries...)
	return changed
}

func (r *publicRoster) mergeEntries(now time.Time, entries ...publicPeerEntry) (bool, bool) {
	if r == nil {
		return false, false
	}
	nowUnix := now.Unix()
	changed := false
	added := false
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
		lanStr := strings.TrimSpace(e.LANAddr)
		accID, cert := verifiedAccountID(id, e.DeviceCert, now, r.revokedFn)
		prev, exists := r.peers[id]
		if !exists {
			if len(r.peers) >= publicGroupMaxPeers {
				continue
			}
			r.peers[id] = publicPeerEntry{
				PeerID:     id,
				FabricIPv4: ipStr,
				FabricPort: e.FabricPort,
				LANAddr:    lanStr,
				AccountID:  accID,
				DeviceCert: cert,
				SeenAt:     e.SeenAt,
				Trusted:    e.Trusted,
				SenderKey:  e.SenderKey,
			}
			changed = true
			added = true
			continue
		}
		// SALP-M5: same peer_id under a different signing key is a conflict;
		// keep the trusted side, and first-seen wins between equal trust.
		if prev.SenderKey != "" && e.SenderKey != "" && prev.SenderKey != e.SenderKey {
			if !prev.Trusted && e.Trusted {
				// fall through to replace below
			} else if prev.Trusted && !e.Trusted {
				continue
			} else {
				continue
			}
		}
		// SALP-M5: SeenAt only overwrites within the same signing key, so a
		// future-dated claim from another key cannot hijack the entry.
		sameKey := prev.SenderKey == "" || e.SenderKey == "" || prev.SenderKey == e.SenderKey
		if sameKey && (e.SeenAt > prev.SeenAt || (prev.FabricIPv4 == "" && ipStr != "") || (prev.LANAddr == "" && lanStr != "") || (prev.AccountID == "" && accID != "")) {
			if ipStr == "" {
				ipStr = prev.FabricIPv4
			}
			if lanStr == "" {
				lanStr = prev.LANAddr
			}
			if accID == "" {
				accID, cert = prev.AccountID, prev.DeviceCert
			}
			// The advertised port follows the newest knowledge (SALP #107
			// follow-up): a portless legacy entry is upgraded when the peer
			// starts advertising one.
			port := prev.FabricPort
			if e.FabricPort > 0 {
				port = e.FabricPort
			}
			trusted, senderKey := prev.Trusted, prev.SenderKey
			if e.Trusted {
				trusted, senderKey = e.Trusted, e.SenderKey
			}
			r.peers[id] = publicPeerEntry{
				PeerID:     id,
				FabricIPv4: ipStr,
				FabricPort: port,
				LANAddr:    lanStr,
				AccountID:  accID,
				DeviceCert: cert,
				SeenAt:     max(e.SeenAt, prev.SeenAt),
				Trusted:    trusted,
				SenderKey:  senderKey,
			}
			if prev.FabricIPv4 != ipStr || prev.LANAddr != lanStr || prev.AccountID != accID {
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
	return changed, added
}

func (r *publicRoster) snapshot(now time.Time) []publicPeerSnapshot {
	if r == nil {
		return nil
	}
	nowUnix := now.Unix()
	ttlSec := int64(publicGroupPeerTTL.Seconds())
	onlineSec := int64(publicGroupOnlineWindow.Seconds())
	r.mu.Lock()
	out := make([]publicPeerSnapshot, 0, len(r.peers))
	for _, e := range r.peers {
		if nowUnix-e.SeenAt > ttlSec {
			continue
		}
		out = append(out, publicPeerSnapshot{
			PeerID:     e.PeerID,
			FabricIPv4: e.FabricIPv4,
			FabricPort: e.FabricPort,
			LANAddr:    e.LANAddr,
			AccountID:  e.AccountID,
			Online:     nowUnix-e.SeenAt <= onlineSec,
			SeenAt:     e.SeenAt,
			Trusted:    e.Trusted,
		})
	}
	r.mu.Unlock()
	sort.Slice(out, func(i, j int) bool { return out[i].PeerID < out[j].PeerID })
	return out
}

func (r *publicRoster) buildLANBeacon(now time.Time) publicLANBeacon {
	r.mu.Lock()
	defer r.mu.Unlock()
	accID, cert := verifiedAccountID(r.selfID, r.selfCert, now, r.revokedFn)
	beacon := publicLANBeacon{
		Kind:       publicGroupLANKindV2,
		PeerID:     r.selfID,
		FabricIPv4: r.selfIPv4,
		FabricPort: r.selfPort,
		AccountID:  accID,
		DeviceCert: cert,
		SentAt:     now.Unix(),
	}
	if r.revocationsFn != nil {
		beacon.Revocations = r.revocationsFn()
	}
	if r.selfKey != nil {
		if pub, err := r.selfKey.PublicKey(); err == nil {
			beacon.SenderPub = base64.RawURLEncoding.EncodeToString(pub)
		}
		copy := beacon
		copy.Sig = ""
		if sig, err := r.signPublicFrame(copy); err == nil {
			beacon.Sig = sig
		}
	}
	return beacon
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
		accID, cert := verifiedAccountID(r.selfID, r.selfCert, now, r.revokedFn)
		list = append(list, publicPeerEntry{
			PeerID:     r.selfID,
			FabricIPv4: r.selfIPv4,
			FabricPort: r.selfPort,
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
	accID, cert := verifiedAccountID(r.selfID, r.selfCert, now, r.revokedFn)
	frame := publicGroupFrame{
		Kind:       publicGroupGossipKindV2,
		PeerID:     r.selfID,
		FabricIPv4: r.selfIPv4,
		FabricPort: r.selfPort,
		AccountID:  accID,
		DeviceCert: cert,
		Peers:      list,
	}
	if r.revocationsFn != nil {
		frame.Revocations = r.revocationsFn()
		log.Printf("SALPDEBUG gossip send revocations=%d", len(frame.Revocations))
	}
	if r.selfKey != nil {
		if pub, err := r.selfKey.PublicKey(); err == nil {
			frame.SenderPub = base64.RawURLEncoding.EncodeToString(pub)
		}
		copy := frame
		copy.Sig = ""
		if sig, err := r.signPublicFrame(copy); err == nil {
			frame.Sig = sig
		}
	}
	return frame
}

// buildFrameFor builds the gossip frame; full=false sends only the self entry
// (SALP-M5 dial-back leak mitigation for beacon-only unverified peers).
func (r *publicRoster) buildFrameFor(now time.Time, full bool) publicGroupFrame {
	if full {
		return r.buildFrame(now)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	nowUnix := now.Unix()
	var list []publicPeerEntry
	if r.selfID != "" {
		accID, cert := verifiedAccountID(r.selfID, r.selfCert, now, r.revokedFn)
		list = append(list, publicPeerEntry{
			PeerID:     r.selfID,
			FabricIPv4: r.selfIPv4,
			FabricPort: r.selfPort,
			AccountID:  accID,
			DeviceCert: cert,
			SeenAt:     nowUnix,
		})
	}
	frame := publicGroupFrame{
		Kind:       publicGroupGossipKindV2,
		PeerID:     r.selfID,
		FabricIPv4: r.selfIPv4,
		FabricPort: r.selfPort,
		Peers:      list,
	}
	if r.revocationsFn != nil {
		frame.Revocations = r.revocationsFn()
	}
	if r.selfKey != nil {
		if pub, err := r.selfKey.PublicKey(); err == nil {
			frame.SenderPub = base64.RawURLEncoding.EncodeToString(pub)
		}
		copy := frame
		copy.Sig = ""
		if sig, err := r.signPublicFrame(copy); err == nil {
			frame.Sig = sig
		}
	}
	return frame
}

// publicPeerDialTarget carries both address families of one peer so callers
// can walk the chain per peer instead of committing to a single address.
type publicPeerDialTarget struct {
	FabricAddr string
	LANAddr    string
}

func (r *publicRoster) pickTargets(maxCount int) []string {
	tgts := r.pickTargetsTyped(maxCount)
	out := make([]string, 0, len(tgts))
	for _, t := range tgts {
		if t.LANAddr != "" {
			out = append(out, t.LANAddr)
			continue
		}
		out = append(out, t.FabricAddr)
	}
	return out
}

func (r *publicRoster) pickTargetsTyped(maxCount int) []publicPeerDialTarget {
	r.mu.Lock()
	defer r.mu.Unlock()
	if maxCount <= 0 {
		return nil
	}
	out := make([]publicPeerDialTarget, 0, len(r.peers))
	for _, e := range r.peers {
		// SALP-M5: dial-back targets must be signature-verified when this
		// node signs; untrusted (beacon-only) entries stay discovery-only.
		if r.selfKey != nil && !e.Trusted {
			continue
		}
		t := publicPeerDialTarget{}
		if e.FabricIPv4 != "" && e.FabricIPv4 != r.selfIPv4 {
			t.FabricAddr = net.JoinHostPort(e.FabricIPv4, strconv.Itoa(int(r.port)))
		}
		if e.LANAddr != "" && e.LANAddr != r.selfIPv4 {
			t.LANAddr = net.JoinHostPort(e.LANAddr, strconv.Itoa(int(r.port)))
		}
		if t.FabricAddr == "" && t.LANAddr == "" {
			continue
		}
		out = append(out, t)
	}
	if len(out) <= maxCount {
		return out
	}
	rand.Shuffle(len(out), func(i, j int) { out[i], out[j] = out[j], out[i] })
	return out[:maxCount]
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

func recoverNodePanic(component string) {
	if r := recover(); r != nil {
		log.Printf("salp panic (%s): %v\n%s", component, r, debug.Stack())
	}
}

func (r *publicRoster) handleConn(conn net.Conn) {
	defer recoverNodePanic("public-roster-conn")
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
	rd := bufio.NewReaderSize(io.LimitReader(conn, publicGroupMaxChatFrameBytes), publicGroupMaxFrameBytes)
	line, err := rd.ReadBytes('\n')
	log.Printf("SALPDEBUG handleConn read: err=%v len=%d", err, len(line))
	if err != nil {
		return
	}
	var env struct {
		Kind string `json:"kind"`
	}
	if err := json.Unmarshal(line, &env); err != nil {
		log.Printf("SALPDEBUG handleConn unmarshal: err=%v", err)
		return
	}
	r.mu.Lock()
	chatHandlerSet := r.onChatFrame != nil
	r.mu.Unlock()
	log.Printf("SALPDEBUG handleConn kind=%q chatHandlerSet=%v", env.Kind, chatHandlerSet)
	if env.Kind == publicGroupChatKind || env.Kind == publicGroupChatKindV2 {
		r.mu.Lock()
		handler := r.onChatFrame
		r.mu.Unlock()
		if handler != nil {
			_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
			handler(line, conn)
		}
		return
	}
	if env.Kind == publicGroupVoiceRoomKind {
		r.mu.Lock()
		handler := r.onVoiceRoomFrame
		r.mu.Unlock()
		if handler != nil {
			_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
			handler(line, conn)
		}
		return
	}
	if len(line) > publicGroupMaxFrameBytes {
		return
	}
	if env.Kind == updater.PeerUpdateFrameKind {
		r.mu.Lock()
		handler := r.onUpdateConn
		r.mu.Unlock()
		if handler != nil {
			_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
			handler(line, conn)
		}
		return
	}
	var in publicGroupFrame
	if err := json.Unmarshal(line, &in); err != nil || (in.Kind != publicGroupGossipKind && in.Kind != publicGroupGossipKindV2) || in.PeerID == "" || in.PeerID == r.selfID {
		return
	}
	now := time.Now()
	frameTrusted := verifyPublicFrameSig(in.SenderPub, in.Sig, frameCopyWithoutSig(in), in.PeerID)
	peerTag := in.PeerID
	if len(peerTag) > 8 {
		peerTag = peerTag[:8]
	}
	log.Printf("SALPDEBUG gossip recv peer=%s kind=%s fabricPort=%d peers=%d", peerTag, in.Kind, in.FabricPort, len(in.Peers))
	entries := make([]publicPeerEntry, 0, len(in.Peers)+1)
	entries = append(entries, publicPeerEntry{PeerID: in.PeerID, FabricIPv4: in.FabricIPv4, FabricPort: in.FabricPort, AccountID: in.AccountID, DeviceCert: in.DeviceCert, SeenAt: now.Unix(), Trusted: frameTrusted, SenderKey: in.SenderPub})
	entries = append(entries, in.Peers...)
	r.merge(now, entries...)
	log.Printf("SALPDEBUG gossip recv revocations=%d", len(in.Revocations))
	r.applyRemoteRevocations(in.Revocations)
	_ = writePublicGroupFrame(conn, r.buildFrame(now))
}

// frameCopyWithoutSig returns a frame copy with Sig zeroed, the canonical
// bytes the signature covers.
func frameCopyWithoutSig(in publicGroupFrame) publicGroupFrame {
	c := in
	c.Sig = ""
	return c
}

// beaconCopyWithoutSig returns a beacon copy with Sig zeroed.
func beaconCopyWithoutSig(in publicLANBeacon) publicLANBeacon {
	c := in
	c.Sig = ""
	return c
}

// peerTrustedFor reports whether a dial address belongs to a signature-
// verified roster entry; unknown addresses count as untrusted.
func (r *publicRoster) peerTrustedFor(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, e := range r.peers {
		if !e.Trusted {
			continue
		}
		if e.FabricIPv4 == host || e.LANAddr == host {
			return true
		}
	}
	return false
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
	// SALP-M5: a beacon-only unverified peer receives the reduced frame
	// (self entry only); the full roster goes to verified fabric peers.
	if err := writePublicGroupFrame(conn, r.buildFrameFor(now, r.peerTrustedFor(addr))); err != nil {
		return err
	}
	in, err := readPublicGroupFrame(conn)
	if err != nil || (in.Kind != publicGroupGossipKind && in.Kind != publicGroupGossipKindV2) || in.PeerID == "" || in.PeerID == r.selfID {
		return err
	}
	frameTrusted := verifyPublicFrameSig(in.SenderPub, in.Sig, frameCopyWithoutSig(in), in.PeerID)
	entries := make([]publicPeerEntry, 0, len(in.Peers)+1)
	entries = append(entries, publicPeerEntry{PeerID: in.PeerID, FabricIPv4: in.FabricIPv4, FabricPort: in.FabricPort, AccountID: in.AccountID, DeviceCert: in.DeviceCert, SeenAt: time.Now().Unix(), Trusted: frameTrusted, SenderKey: in.SenderPub})
	entries = append(entries, in.Peers...)
	r.merge(time.Now(), entries...)
	r.applyRemoteRevocations(in.Revocations)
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

func lanBroadcastTargets(port uint16) []string {
	portStr := strconv.Itoa(int(port))
	seen := make(map[string]bool)
	var out []string
	add := func(host string) {
		ep := net.JoinHostPort(host, portStr)
		if !seen[ep] {
			seen[ep] = true
			out = append(out, ep)
		}
	}
	ifaces, err := net.Interfaces()
	if err == nil {
		for _, iface := range ifaces {
			if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 || iface.Flags&net.FlagBroadcast == 0 {
				continue
			}
			addrs, err := iface.Addrs()
			if err != nil {
				continue
			}
			for _, a := range addrs {
				ipNet, ok := a.(*net.IPNet)
				if !ok || ipNet.IP == nil {
					continue
				}
				ip4 := ipNet.IP.To4()
				if ip4 == nil || ip4.IsLoopback() || ip4.IsUnspecified() {
					continue
				}
				mask := ipNet.Mask
				if len(mask) == net.IPv6len {
					mask = mask[12:16]
				}
				ones, bits := net.IPMask(mask).Size()
				if bits != 32 || ones <= 0 || ones >= 31 {
					continue
				}
				bcast := make(net.IP, 4)
				for i := 0; i < 4; i++ {
					bcast[i] = ip4[i] | ^mask[i]
				}
				add(bcast.String())
			}
		}
	}
	add("255.255.255.255")
	return out
}

func startPublicLANPresenceLoop(
	ctx context.Context,
	conn net.PacketConn,
	targetsFn func() []string,
	interval time.Duration,
	roster *publicRoster,
	onNewPeer func(fabricIPv4 string),
) {
	if conn == nil || roster == nil {
		return
	}
	if interval <= 0 {
		interval = publicGroupLANInterval
	}
	localPort := 0
	if ua, ok := conn.LocalAddr().(*net.UDPAddr); ok {
		localPort = ua.Port
	}
	go func() {
		defer recoverNodePanic("public-lan-closer")
		<-ctx.Done()
		_ = conn.Close()
	}()
	go func() {
		defer recoverNodePanic("public-lan-reader")
		buf := make([]byte, publicGroupLANMaxBytes+1)
		lastReply := make(map[string]time.Time)
		for {
			n, from, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			if n <= 0 || n > publicGroupLANMaxBytes {
				continue
			}
			var b publicLANBeacon
			if err := json.Unmarshal(buf[:n], &b); err != nil {
				continue
			}
			id := strings.TrimSpace(b.PeerID)
			if (b.Kind != publicGroupLANKind && b.Kind != publicGroupLANKindV2) || id == "" || id == roster.selfID || len(id) > 128 {
				continue
			}
			now := time.Now()
			diff := now.Unix() - b.SentAt
			if diff < 0 {
				diff = -diff
			}
			if diff > int64((5 * time.Minute).Seconds()) {
				continue
			}
			lanIP := ""
			fromPort := 0
			if ua, ok := from.(*net.UDPAddr); ok && ua.IP != nil {
				fromPort = ua.Port
				if !ua.IP.IsUnspecified() && !ua.IP.IsMulticast() {
					lanIP = ua.IP.String()
				}
			}
			beaconTrusted := verifyPublicFrameSig(b.SenderPub, b.Sig, beaconCopyWithoutSig(b), id)
			roster.applyRemoteRevocations(b.Revocations)
			_, added := roster.mergeEntries(now, publicPeerEntry{
				PeerID:     id,
				FabricIPv4: b.FabricIPv4,
				FabricPort: b.FabricPort,
				LANAddr:    lanIP,
				AccountID:  b.AccountID,
				DeviceCert: b.DeviceCert,
				SeenAt:     now.Unix(),
				Trusted:    beaconTrusted,
				SenderKey:  b.SenderPub,
			})
			if added || fromPort != localPort {
				key := from.String()
				if last, ok := lastReply[key]; !ok || now.Sub(last) >= 2*time.Second {
					if len(lastReply) >= publicGroupMaxPeers {
						for k, t := range lastReply {
							if now.Sub(t) >= 2*time.Second {
								delete(lastReply, k)
							}
						}
					}
					if len(lastReply) < publicGroupMaxPeers {
						lastReply[key] = now
					}
					if raw, err := json.Marshal(roster.buildLANBeacon(now)); err == nil && len(raw) <= publicGroupLANMaxBytes {
						_, _ = conn.WriteTo(raw, from)
					}
				}
			}
			if added && onNewPeer != nil {
				if addr, err := fabricAddr(strings.TrimSpace(b.FabricIPv4)); err == nil {
					targetIP := addr.String()
					go func() {
						defer recoverNodePanic("public-lan-exchange")
						onNewPeer(targetIP)
					}()
				}
			}
		}
	}()
	go func() {
		defer recoverNodePanic("public-lan-sender")
		sendOnce := func() {
			raw, err := json.Marshal(roster.buildLANBeacon(time.Now()))
			if err != nil || len(raw) > publicGroupLANMaxBytes {
				return
			}
			var targets []string
			if targetsFn != nil {
				targets = targetsFn()
			}
			for _, t := range targets {
				ua, err := net.ResolveUDPAddr("udp4", t)
				if err != nil {
					continue
				}
				_, _ = conn.WriteTo(raw, ua)
			}
		}
		sendOnce()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				sendOnce()
			}
		}
	}()
}

func (r *publicRoster) collectFabricTargets(ctx context.Context, fabric transport.OverlayBackend, seeds []string) []string {
	targets := make([]string, 0, len(seeds)+publicGroupRouteFanout+publicGroupGossipFanout)
	seen := make(map[string]bool)
	add := func(ep string) {
		if ep != "" && !seen[ep] {
			seen[ep] = true
			targets = append(targets, ep)
		}
	}
	for _, s := range seeds {
		add(s)
	}
	r.mu.Lock()
	selfIP := r.selfIPv4
	port := r.port
	r.mu.Unlock()
	if port == 0 {
		port = PublicGroupGossipPort
	}
	portStr := strconv.Itoa(int(port))
	if rl, ok := fabric.(fabricRouteLister); ok {
		rctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		routeIPs, err := rl.RouteIPv4s(rctx)
		cancel()
		if err == nil && len(routeIPs) > 0 {
			valid := make([]string, 0, len(routeIPs))
			for _, ip := range routeIPs {
				addr, err := fabricAddr(strings.TrimSpace(ip))
				if err != nil {
					continue
				}
				s := addr.String()
				if s == selfIP {
					continue
				}
				valid = append(valid, s)
			}
			if len(valid) > publicGroupRouteFanout {
				rand.Shuffle(len(valid), func(i, j int) { valid[i], valid[j] = valid[j], valid[i] })
				valid = valid[:publicGroupRouteFanout]
			}
			for _, ip := range valid {
				add(net.JoinHostPort(ip, portStr))
			}
		}
	}
	for _, t := range r.pickTargets(publicGroupGossipFanout) {
		add(t)
	}
	return targets
}

func (d *Node) startPublicGroupGossipLoop(ctx context.Context) {
	d.privateMu.Lock()
	fabric := d.fabric
	d.initPublicRosterLocked()
	roster := d.publicRoster
	d.privateMu.Unlock()
	if fabric == nil || roster == nil {
		log.Printf("SALPDEBUG gossip-loop: fabric!=nil:%v roster!=nil:%v", fabric != nil, roster != nil)
		return
	}
	currentFabric := func() transport.OverlayBackend {
		d.privateMu.Lock()
		f := d.fabric
		d.privateMu.Unlock()
		return f
	}
	if d.ensurePublicGroup != nil {
		d.ensurePublicGroup(roster.memberIDs()...)
	}
	ln, err := fabric.Listen(ctx, PublicGroupGossipPort)
	log.Printf("SALPDEBUG gossip listen %d: err=%v ln!=nil:%v", PublicGroupGossipPort, err, ln != nil)
	serveGossip := func(l net.Listener, record func()) {
		go func() {
			defer recoverNodePanic("public-gossip-accept")
			defer l.Close()
			sem := make(chan struct{}, publicGroupMaxConns)
			for {
				conn, err := l.Accept()
				if err != nil {
					log.Printf("SALPDEBUG gossip accept: err=%v conn!=nil:%v", err, conn != nil)
					if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
						return
					}
					// Transient accept failures (fd exhaustion, temporary network
					// errors) must not kill the listener loop; back off and retry.
					time.Sleep(publicGroupAcceptRetryDelay)
					continue
				}
				select {
				case sem <- struct{}{}:
					go func(c net.Conn) {
						defer func() { <-sem }()
						roster.handleConn(c)
					}(conn)
				default:
					_ = conn.Close()
				}
			}
		}()
		record()
	}
	if err == nil && ln != nil {
		serveGossip(ln, func() {
			d.privateMu.Lock()
			d.publicGossipLn = ln
			d.privateMu.Unlock()
		})
	}
	// Kernel-visible listener beside the user-space overlay listener: LAN
	// peers can then reach the gossip port even when no overlay mesh path
	// exists between their virtual networks.
	if kln, kerr := net.Listen("tcp4", fmt.Sprintf("0.0.0.0:%d", PublicGroupGossipPort)); kerr == nil {
		serveGossip(kln, func() {
			d.privateMu.Lock()
			d.publicGossipKernelLn = kln
			d.privateMu.Unlock()
		})
	} else {
		log.Printf("SALPDEBUG gossip kernel listen %d: err=%v", PublicGroupGossipPort, kerr)
	}
	if os.Getenv("SALP_DISABLE_LAN_DISCOVERY") != "1" {
		lc := lanUDPListenConfig()
		conn, err := lc.ListenPacket(ctx, "udp4", fmt.Sprintf("0.0.0.0:%d", PublicGroupLANPort))
		if err != nil {
			conn, err = lc.ListenPacket(ctx, "udp4", "0.0.0.0:0")
		}
		if err == nil && conn != nil {
			d.privateMu.Lock()
			d.publicLANConn = conn
			d.privateMu.Unlock()
			startPublicLANPresenceLoop(
				ctx,
				conn,
				func() []string { return lanBroadcastTargets(PublicGroupLANPort) },
				publicGroupLANInterval,
				roster,
				func(fabricIPv4 string) {
					if cur := currentFabric(); cur != nil && ctx.Err() == nil {
						_ = roster.exchangeWith(ctx, cur.Dial, net.JoinHostPort(fabricIPv4, strconv.Itoa(int(PublicGroupGossipPort))))
					}
				},
			)
		}
	}
	seeds := parsePublicGroupSeeds(os.Getenv("SALP_PUBLIC_GROUP_SEEDS"), PublicGroupGossipPort)
	go func() {
		defer recoverNodePanic("public-gossip-loop")
		round := func() {
			cur := currentFabric()
			if cur == nil {
				return
			}
			targets := roster.collectFabricTargets(ctx, cur, seeds)
			for _, addr := range targets {
				if ctx.Err() != nil {
					return
				}
				_ = roster.exchangeWith(ctx, cur.Dial, addr)
			}
		}
		round()
		for _, delay := range []time.Duration{2 * time.Second, 5 * time.Second} {
			timer := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
				round()
			}
		}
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
		d.publicRoster.setSelfKey(d.ident)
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
	d.publicRoster.setSelfKey(d.ident)
	// The configured overlay port can be zero with the mux defaulting it
	// internally; advertise the port the mux actually listens on.
	selfPort := d.cfg.OverlayPort
	if mux := d.activeMuxLocked(); mux != nil {
		if addr := mux.ListenAddr(); addr != "" {
			if host, portStr, err := net.SplitHostPort(addr); err == nil && host != "" {
				if n, err := strconv.Atoi(portStr); err == nil && n > 0 {
					selfPort = uint16(n)
				}
			}
		}
	}
	log.Printf("SALPDEBUG roster selfPort=%d cfgOverlay=%d listenAddr=%q", selfPort, d.cfg.OverlayPort, func() string {
		if mux := d.activeMuxLocked(); mux != nil {
			return mux.ListenAddr()
		}
		return ""
	}())
	d.publicRoster.setSelfPort(selfPort)
	d.publicRoster.setRevokedFn(func(pid string) bool {
		d.account.mu.Lock()
		defer d.account.mu.Unlock()
		return d.account.isRevokedDeviceLocked(pid)
	})
	d.publicRoster.setRevocationPropagation(
		func() []identity.DeviceRevocation {
			d.account.mu.RLock()
			defer d.account.mu.RUnlock()
			return append([]identity.DeviceRevocation(nil), d.account.revocations...)
		},
		func(recs []identity.DeviceRevocation) {
			d.account.mergeRemoteRevocations(recs)
		},
	)
	d.publicRoster.setUpdateHandler(d.servePeerUpdateFrame)
	d.publicRoster.setChatHandler(d.handlePublicGroupChatFrame)
	d.publicRoster.setVoiceRoomFrameHandler(d.handleVoiceRoomFrame)
	if d.voiceRoom != nil {
		d.voiceRoom.SetRoomStateSink(d.broadcastVoiceRoomState)
	}
}
