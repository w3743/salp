package node

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/w3743/salp/pkg/transport"
)

const (
	// LANOnboardKind identifies the versioned LAN onboarding discovery beacon.
	// Discovery beacons never grant network admission or private access.
	LANOnboardKind = "salp-lan-onboard-v1"

	// LANOnboardVersion is the wire schema version for onboarding beacons.
	LANOnboardVersion = 1

	lanOnboardMaxBytes      = 1024
	lanOnboardMaxCandidates = 64
	lanOnboardMaxSkew       = 30 * time.Second
	lanOnboardTTL           = 30 * time.Second
	lanOnboardMinRate       = 500 * time.Millisecond
)

// DefaultAutoListenPorts lists the TCP candidate ports attempted in order by
// desktop auto-onboarding mode so Salp can coexist with an already running
// EasyTier instance without killing or hijacking its listener.
var DefaultAutoListenPorts = []uint16{11010, 11011, 11012}

// ErrAutoListenExhausted is returned when every candidate TCP port is already in use.
var ErrAutoListenExhausted = errors.New("lan onboarding: all candidate listen ports are in use")

// LANOnboardBeacon is the minimal public announcement broadcast by a host
// after its embedded listener has actually bound to Port. It intentionally
// omits member lists, device codes, invitations, and key material.
type LANOnboardBeacon struct {
	Kind        string `json:"kind"`
	Version     int    `json:"version"`
	CandidateID string `json:"candidate_id"`
	Label       string `json:"label,omitempty"`
	Port        uint16 `json:"port"`
	SentAt      int64  `json:"sent_at"`
}

// LANOnboardCandidate represents a validated, non-expired same-subnet host.
// Addr is always derived from the actual UDP packet source address, never
// from a payload field.
type LANOnboardCandidate struct {
	Iface       string `json:"iface"`
	CandidateID string `json:"candidate_id"`
	Label       string `json:"label,omitempty"`
	Addr        string `json:"addr"` // ip:port derived from packet source + validated port
	Port        uint16 `json:"port"`
	LastSeen    int64  `json:"last_seen"`
}

func isAllowedAutoPort(port uint16, allowed []uint16) bool {
	if len(allowed) == 0 {
		allowed = DefaultAutoListenPorts
	}
	for _, p := range allowed {
		if port == p {
			return true
		}
	}
	return false
}

// EncodeLANOnboardBeacon serializes and validates an outbound discovery beacon.
func EncodeLANOnboardBeacon(b LANOnboardBeacon) ([]byte, error) {
	if b.Kind == "" {
		b.Kind = LANOnboardKind
	}
	if b.Version == 0 {
		b.Version = LANOnboardVersion
	}
	if b.Kind != LANOnboardKind || b.Version != LANOnboardVersion {
		return nil, errors.New("lan onboarding: unsupported beacon kind or version")
	}
	b.CandidateID = strings.TrimSpace(b.CandidateID)
	if b.CandidateID == "" || len(b.CandidateID) > 64 {
		return nil, errors.New("lan onboarding: invalid candidate_id")
	}
	b.Label = strings.TrimSpace(b.Label)
	if len(b.Label) > 64 {
		return nil, errors.New("lan onboarding: label too long")
	}
	if !isAllowedAutoPort(b.Port, DefaultAutoListenPorts) {
		return nil, fmt.Errorf("lan onboarding: port %d outside allowed range", b.Port)
	}
	if b.SentAt <= 0 {
		return nil, errors.New("lan onboarding: sent_at must be positive")
	}
	raw, err := json.Marshal(b)
	if err != nil {
		return nil, err
	}
	if len(raw) > lanOnboardMaxBytes {
		return nil, errors.New("lan onboarding: beacon exceeds maximum size")
	}
	return raw, nil
}

// ParseLANOnboardBeacon strictly decodes a discovery beacon, rejecting unknown
// fields (so no stray secrets or target addresses can sneak in), oversized
// payloads, wrong versions, out-of-range ports, and stale/future timestamps.
func ParseLANOnboardBeacon(raw []byte, now time.Time) (LANOnboardBeacon, error) {
	if len(raw) == 0 || len(raw) > lanOnboardMaxBytes {
		return LANOnboardBeacon{}, errors.New("lan onboarding: invalid beacon size")
	}
	var b LANOnboardBeacon
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&b); err != nil {
		return LANOnboardBeacon{}, fmt.Errorf("lan onboarding: malformed beacon: %w", err)
	}
	if dec.More() {
		return LANOnboardBeacon{}, errors.New("lan onboarding: trailing data in beacon")
	}
	if b.Kind != LANOnboardKind || b.Version != LANOnboardVersion {
		return LANOnboardBeacon{}, errors.New("lan onboarding: unsupported beacon kind or version")
	}
	b.CandidateID = strings.TrimSpace(b.CandidateID)
	if b.CandidateID == "" || len(b.CandidateID) > 64 {
		return LANOnboardBeacon{}, errors.New("lan onboarding: invalid candidate_id")
	}
	b.Label = strings.TrimSpace(b.Label)
	if len(b.Label) > 64 {
		return LANOnboardBeacon{}, errors.New("lan onboarding: label too long")
	}
	if !isAllowedAutoPort(b.Port, DefaultAutoListenPorts) {
		return LANOnboardBeacon{}, fmt.Errorf("lan onboarding: port %d outside allowed range", b.Port)
	}
	sent := time.Unix(b.SentAt, 0)
	if b.SentAt <= 0 || now.Sub(sent) > lanOnboardTTL || sent.Sub(now) > lanOnboardMaxSkew {
		return LANOnboardBeacon{}, errors.New("lan onboarding: expired or future-dated beacon")
	}
	return b, nil
}

// LANOnboardRegistry tracks validated same-subnet onboarding candidates with
// deduplication, rate limiting, expiry, and bounded capacity.
type LANOnboardRegistry struct {
	mu            sync.Mutex
	selfID        string
	allowedPorts  []uint16
	ttl           time.Duration
	maxCandidates int
	minInterval   time.Duration
	candidates    map[string]LANOnboardCandidate
	lastAccepted  map[string]time.Time
}

// NewLANOnboardRegistry creates a bounded candidate registry for one node.
func NewLANOnboardRegistry(selfID string) *LANOnboardRegistry {
	return &LANOnboardRegistry{
		selfID:        strings.TrimSpace(selfID),
		allowedPorts:  append([]uint16(nil), DefaultAutoListenPorts...),
		ttl:           lanOnboardTTL,
		maxCandidates: lanOnboardMaxCandidates,
		minInterval:   lanOnboardMinRate,
		candidates:    make(map[string]LANOnboardCandidate),
		lastAccepted:  make(map[string]time.Time),
	}
}

// Ingest validates raw against srcAddr (actual packet sender) and ifacePrefix
// (the receiving IPv4 subnet prefix). It returns true if the candidate table
// accepted the update.
func (r *LANOnboardRegistry) Ingest(iface string, ifacePrefix netip.Prefix, srcAddr netip.Addr, raw []byte, now time.Time) (bool, error) {
	iface = strings.TrimSpace(iface)
	srcAddr = srcAddr.Unmap()
	if iface == "" || !srcAddr.Is4() || srcAddr.IsUnspecified() || srcAddr.IsMulticast() {
		return false, errors.New("lan onboarding: invalid source interface or address")
	}
	if !ifacePrefix.IsValid() || !ifacePrefix.Addr().Is4() || !ifacePrefix.Contains(srcAddr) {
		return false, errors.New("lan onboarding: source address outside receiving subnet")
	}
	b, err := ParseLANOnboardBeacon(raw, now)
	if err != nil {
		return false, err
	}
	if !isAllowedAutoPort(b.Port, r.allowedPorts) {
		return false, fmt.Errorf("lan onboarding: port %d not permitted", b.Port)
	}
	if r.selfID != "" && b.CandidateID == r.selfID {
		return false, nil // ignore self-broadcast
	}

	key := iface + "\x00" + b.CandidateID
	endpoint := net.JoinHostPort(srcAddr.String(), fmt.Sprint(b.Port))

	r.mu.Lock()
	defer r.mu.Unlock()
	r.pruneLocked(now)

	if prevAt, ok := r.lastAccepted[key]; ok && now.Sub(prevAt) < r.minInterval {
		return false, nil // rate limited
	}
	if _, exists := r.candidates[key]; !exists && len(r.candidates) >= r.maxCandidates {
		return false, errors.New("lan onboarding: candidate limit reached")
	}
	r.candidates[key] = LANOnboardCandidate{
		Iface:       iface,
		CandidateID: b.CandidateID,
		Label:       b.Label,
		Addr:        endpoint,
		Port:        b.Port,
		LastSeen:    now.Unix(),
	}
	r.lastAccepted[key] = now
	return true, nil
}

// Candidates returns sorted, non-expired onboarding candidates.
func (r *LANOnboardRegistry) Candidates(now time.Time) []LANOnboardCandidate {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.pruneLocked(now)
	out := make([]LANOnboardCandidate, 0, len(r.candidates))
	for _, c := range r.candidates {
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CandidateID != out[j].CandidateID {
			return out[i].CandidateID < out[j].CandidateID
		}
		return out[i].Iface < out[j].Iface
	})
	return out
}

// Clear removes all cached candidates (e.g., when leaving the discovery page).
func (r *LANOnboardRegistry) Clear() {
	r.mu.Lock()
	r.candidates = make(map[string]LANOnboardCandidate)
	r.lastAccepted = make(map[string]time.Time)
	r.mu.Unlock()
}

func (r *LANOnboardRegistry) pruneLocked(now time.Time) {
	cutoff := now.Add(-r.ttl).Unix()
	for k, c := range r.candidates {
		if c.LastSeen < cutoff {
			delete(r.candidates, k)
			delete(r.lastAccepted, k)
		}
	}
}

// isAddrInUse reports whether err indicates a confirmed TCP/UDP bind conflict
// with an already listening process. It avoids matching permission or generic errors.
func isAddrInUse(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, transport.ErrAddrInUse) || errors.Is(err, syscall.EADDRINUSE) || isPlatformAddrInUse(err) {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "address already in use") ||
		strings.Contains(msg, "only one usage of each socket address")
}

// isPermissionError reports whether err indicates a socket permission or
// platform access restriction (e.g. EACCES/EPERM or Windows WSAEACCES 10013).
// Such errors are NOT treated as address-in-use conflicts.
func isPermissionError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EPERM) || isPlatformPermissionError(err) {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "permission denied") ||
		strings.Contains(msg, "access permissions")
}

// tryListenWithFallback attempts to start a listener on each candidate port in
// order. It only advances to the next port when the error confirms the address
// is already in use; permission or unknown errors abort immediately.
func tryListenWithFallback(ctx context.Context, ports []uint16, start func(context.Context, uint16) error) (uint16, error) {
	if len(ports) == 0 {
		ports = DefaultAutoListenPorts
	}
	var lastErr error
	for _, port := range ports {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		err := start(ctx, port)
		if err == nil {
			return port, nil
		}
		if !isAddrInUse(err) {
			return 0, err
		}
		lastErr = err
	}
	return 0, fmt.Errorf("%w: %v", ErrAutoListenExhausted, lastErr)
}
