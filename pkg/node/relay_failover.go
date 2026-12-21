package node

import (
	"errors"
	"strings"
	"sync"
	"time"
)

const defaultRelayCooldown = 30 * time.Second

// PathMode identifies the currently active connectivity path shown to the user.
type PathMode string

const (
	PathDirect  PathMode = "direct"
	PathRelay   PathMode = "relay"
	PathOffline PathMode = "offline"
)

// ErrNoHealthyPath is returned when neither direct connectivity nor any
// configured relay is available.
var ErrNoHealthyPath = errors.New("relay: no healthy direct or relay path available")

// RelayPathStatus is a user-visible snapshot of the active path selection.
type RelayPathStatus struct {
	Mode         PathMode `json:"mode"`
	ActiveAddr   string   `json:"active_addr,omitempty"`
	IsPrimary    bool     `json:"is_primary,omitempty"`
	LastSwitchAt int64    `json:"last_switch_at,omitempty"`
}

type relayEndpointState struct {
	addr          string
	failures      int
	cooldownUntil time.Time
}

// RelayFailoverSelector selects the preferred reachable path across direct
// peer connectivity, a primary self-hosted relay, and ordered backup relays.
// Failed relays enter a bounded cooldown and are retried automatically once
// the cooldown expires so traffic returns to the primary after recovery.
type RelayFailoverSelector struct {
	mu           sync.Mutex
	relays       []relayEndpointState
	cooldown     time.Duration
	lastMode     PathMode
	lastAddr     string
	lastSwitchAt int64
}

// NewRelayFailoverSelector creates a selector with ordered relays (index 0 is primary).
func NewRelayFailoverSelector(relays []string, cooldown time.Duration) *RelayFailoverSelector {
	if cooldown <= 0 {
		cooldown = defaultRelayCooldown
	}
	seen := make(map[string]bool, len(relays))
	items := make([]relayEndpointState, 0, len(relays))
	for _, r := range relays {
		addr := strings.TrimSpace(r)
		if addr == "" || seen[addr] {
			continue
		}
		seen[addr] = true
		items = append(items, relayEndpointState{addr: addr})
	}
	return &RelayFailoverSelector{
		relays:   items,
		cooldown: cooldown,
		lastMode: PathOffline,
	}
}

// Select picks the best available path at time now using directOK and probeFn.
// Direct connectivity is preferred when available. Otherwise, non-cooled-down
// relays are probed in priority order (primary first).
func (s *RelayFailoverSelector) Select(now time.Time, directAddr string, directOK bool, probeFn func(addr string) bool) (RelayPathStatus, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	directAddr = strings.TrimSpace(directAddr)
	if directOK && directAddr != "" {
		return s.commitLocked(now, PathDirect, directAddr, true), nil
	}

	if probeFn == nil {
		probeFn = func(string) bool { return true }
	}
	for i := range s.relays {
		ep := &s.relays[i]
		if !ep.cooldownUntil.IsZero() && now.Before(ep.cooldownUntil) {
			continue
		}
		if probeFn(ep.addr) {
			ep.failures = 0
			ep.cooldownUntil = time.Time{}
			return s.commitLocked(now, PathRelay, ep.addr, i == 0), nil
		}
		ep.failures++
		ep.cooldownUntil = now.Add(s.cooldown)
	}

	st := s.commitLocked(now, PathOffline, "", false)
	return st, ErrNoHealthyPath
}

// MarkFailed puts addr into cooldown immediately so the next Select fails over.
func (s *RelayFailoverSelector) MarkFailed(addr string, now time.Time) {
	addr = strings.TrimSpace(addr)
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.relays {
		if s.relays[i].addr == addr {
			s.relays[i].failures++
			s.relays[i].cooldownUntil = now.Add(s.cooldown)
			break
		}
	}
}

// Status returns the last committed path snapshot.
func (s *RelayFailoverSelector) Status() RelayPathStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	return RelayPathStatus{
		Mode:         s.lastMode,
		ActiveAddr:   s.lastAddr,
		IsPrimary:    s.lastMode == PathDirect || (len(s.relays) > 0 && s.lastAddr == s.relays[0].addr),
		LastSwitchAt: s.lastSwitchAt,
	}
}

func (s *RelayFailoverSelector) commitLocked(now time.Time, mode PathMode, addr string, isPrimary bool) RelayPathStatus {
	if s.lastMode != mode || s.lastAddr != addr {
		s.lastMode = mode
		s.lastAddr = addr
		s.lastSwitchAt = now.Unix()
	}
	return RelayPathStatus{
		Mode:         s.lastMode,
		ActiveAddr:   s.lastAddr,
		IsPrimary:    isPrimary,
		LastSwitchAt: s.lastSwitchAt,
	}
}
