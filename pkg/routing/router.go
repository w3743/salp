// Package routing implements the Salp hard-constraint route selection engine.
// Direct and relayed candidates are merged into one candidate set, ranked by
// terminal-first path tier (IPv6 direct -> IPv4 direct -> EdgeRelay terminal ->
// DualStack bridge -> CoreSeed fallback), then measured latency, price, and address.
package routing

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"
)

// FlowType identifies a data flow with its own route policy.
type FlowType string

const (
	FlowChat          FlowType = "chat"
	FlowGroupChat     FlowType = "group_chat"
	FlowGroupEvent    FlowType = "group_event"
	FlowMailbox       FlowType = "mailbox"
	FlowCloudUpload   FlowType = "cloud_upload"
	FlowCloudDownload FlowType = "cloud_download"
	FlowExit          FlowType = "exit"
	FlowUpdate        FlowType = "update"
	FlowJoin          FlowType = "join"
	FlowSignaling     FlowType = "signaling"
)

// NodeRole distinguishes constrained leaf terminals, IPv6/dual-stack edge relay
// super-terminals, and lightweight public headless seed nodes.
type NodeRole string

const (
	RoleLeaf      NodeRole = "leaf"
	RoleEdgeRelay NodeRole = "edge_relay"
	RoleCoreSeed  NodeRole = "core_seed"
	// RoleRelay is retained as a backward-compatible alias for backbone relay/seed configs.
	RoleRelay NodeRole = "relay"
)

// Validate checks that the role is known.
func (r NodeRole) Validate() error {
	switch r {
	case RoleLeaf, RoleEdgeRelay, RoleCoreSeed, RoleRelay:
		return nil
	default:
		return fmt.Errorf("routing: unknown node role %q", r)
	}
}

// PathTier classifies how a candidate carries traffic so bulk flows offload onto
// IPv6 direct links and home EdgeRelay terminals rather than public CoreSeed servers.
type PathTier uint8

const (
	TierUnspecified       PathTier = 0
	TierDirectIPv6        PathTier = 1
	TierDirectIPv4        PathTier = 2
	TierTerminalEdgeRelay PathTier = 3
	TierDualStackBridge   PathTier = 4
	TierCoreSeedFallback  PathTier = 5
)

// RoleConfig bounds neighbour and forwarding load per node role.
type RoleConfig struct {
	Role              NodeRole `json:"role"`
	MaxNeighbors      int      `json:"max_neighbors"`
	MaxForwardLoad    float64  `json:"max_forward_load"`
	MaxRelayUploadRat float64  `json:"max_relay_upload_ratio"`
}

// DefaultRoleConfig returns the default limits for a role.
func DefaultRoleConfig(role NodeRole) RoleConfig {
	switch role {
	case RoleEdgeRelay:
		return RoleConfig{
			Role:              RoleEdgeRelay,
			MaxNeighbors:      32,
			MaxForwardLoad:    0.75,
			MaxRelayUploadRat: 0.30,
		}
	case RoleCoreSeed, RoleRelay:
		return RoleConfig{
			Role:              role,
			MaxNeighbors:      128,
			MaxForwardLoad:    0.90,
			MaxRelayUploadRat: 0.90,
		}
	default:
		return RoleConfig{
			Role:              RoleLeaf,
			MaxNeighbors:      8,
			MaxForwardLoad:    0.0,
			MaxRelayUploadRat: 0.0,
		}
	}
}

// RouteCandidate is one way of reaching a target: direct or through a relay.
type RouteCandidate struct {
	PeerID        string   `json:"peer_id"`
	IsDirect      bool     `json:"is_direct"`
	IsIPv6        bool     `json:"is_ipv6,omitempty"`
	RelayID       string   `json:"relay_id,omitempty"`
	RelayRole     NodeRole `json:"relay_role,omitempty"`
	PathTier      PathTier `json:"path_tier,omitempty"`
	LatencyMs     uint32   `json:"latency_ms"`
	Price         int64    `json:"price"`
	AdvertisedBps uint64   `json:"advertised_bps"` // advertised upload bytes per second
	LoadRatio     float64  `json:"load_ratio"`
}

// EffectiveTier derives the candidate's PathTier when PathTier is not explicitly set
// and sufficient IPv6 / RelayRole metadata is provided.
func (c RouteCandidate) EffectiveTier() PathTier {
	if c.PathTier != TierUnspecified {
		return c.PathTier
	}
	if c.IsDirect && c.IsIPv6 {
		return TierDirectIPv6
	}
	if c.RelayRole == RoleEdgeRelay {
		if c.IsIPv6 {
			return TierTerminalEdgeRelay
		}
		return TierDualStackBridge
	}
	if c.RelayRole == RoleCoreSeed || c.RelayRole == RoleRelay {
		return TierCoreSeedFallback
	}
	return TierUnspecified
}

// RoutePolicy holds hard constraints for a flow.
type RoutePolicy struct {
	MaxPricePerMB    int64   `json:"max_price_per_mb"`
	MaxBidPerMB      int64   `json:"max_bid_per_mb"`
	MaxLatencyMs     uint32  `json:"max_latency_ms"`
	MinBandwidthKbps uint64  `json:"min_bandwidth_kbps"`
	MaxLoadRatio     float64 `json:"max_load_ratio"`
	MaxConcurrency   int     `json:"max_concurrency"`
	ForbidCoreSeed   bool    `json:"forbid_core_seed,omitempty"`
}

const trustedLatencyMaxAge = 5 * time.Minute

type latencySample struct {
	ms uint32
	at time.Time
}

// Router stores route candidates and locally measured latency samples.
type Router struct {
	mu      sync.RWMutex
	routes  map[string][]RouteCandidate
	latency map[string]latencySample
	hooks   []QuotaHook
	role    RoleConfig
}

// NewRouter creates an empty router with the given node role.
func NewRouter(role NodeRole) *Router {
	cfg := DefaultRoleConfig(role)
	return &Router{
		routes:  make(map[string][]RouteCandidate),
		latency: make(map[string]latencySample),
		role:    cfg,
	}
}

// SetRole updates the node role limits.
func (r *Router) SetRole(role NodeRole) error {
	if err := role.Validate(); err != nil {
		return err
	}
	r.mu.Lock()
	r.role = DefaultRoleConfig(role)
	r.mu.Unlock()
	return nil
}

// Role returns the active role configuration.
func (r *Router) Role() RoleConfig {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.role
}

// SetCandidates replaces the candidate set for targetPeer.
func (r *Router) SetCandidates(targetPeer string, candidates []RouteCandidate) {
	r.mu.Lock()
	r.routes[targetPeer] = append([]RouteCandidate(nil), candidates...)
	r.mu.Unlock()
}

// AddCandidate appends a candidate for targetPeer.
func (r *Router) AddCandidate(targetPeer string, c RouteCandidate) {
	r.mu.Lock()
	r.routes[targetPeer] = append(r.routes[targetPeer], c)
	r.mu.Unlock()
}

// RecordProbe records a locally measured latency sample for peerID.
func (r *Router) RecordProbe(peerID string, latencyMs uint32, at time.Time) {
	if at.IsZero() {
		at = time.Now()
	}
	r.mu.Lock()
	r.latency[peerID] = latencySample{ms: latencyMs, at: at}
	r.mu.Unlock()
}

// RegisterQuotaHook adds a quota/billing hook.
func (r *Router) RegisterQuotaHook(hook QuotaHook) {
	if hook == nil {
		return
	}
	r.mu.Lock()
	r.hooks = append(r.hooks, hook)
	r.mu.Unlock()
}

// CheckQuotas runs all registered hooks for a flow/peer transfer.
func (r *Router) CheckQuotas(ctx context.Context, flowType FlowType, peerID string, bytes int64) error {
	r.mu.RLock()
	hooks := append([]QuotaHook(nil), r.hooks...)
	r.mu.RUnlock()
	for _, h := range hooks {
		if err := h.Allow(ctx, flowType, peerID, bytes); err != nil {
			return err
		}
	}
	return nil
}

// SelectRoutes merges direct and relay candidates for targetPeer, applies the
// hard filters, and returns them stably sorted by PathTier (when tiered),
// measured latency, price, then address.
func (r *Router) SelectRoutes(ctx context.Context, flowType FlowType, targetPeer string, policy RoutePolicy) ([]RouteCandidate, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	r.mu.RLock()
	var candidates []RouteCandidate
	if targetPeer == "" {
		for _, cs := range r.routes {
			candidates = append(candidates, cs...)
		}
	} else {
		candidates = append(candidates, r.routes[targetPeer]...)
	}
	samples := make(map[string]latencySample, len(r.latency))
	for k, v := range r.latency {
		samples[k] = v
	}
	r.mu.RUnlock()

	now := time.Now()
	maxPrice := policy.MaxPricePerMB
	if maxPrice <= 0 {
		maxPrice = policy.MaxBidPerMB
	}
	enforcePrice := flowType != FlowUpdate && maxPrice > 0

	type ranked struct {
		c      RouteCandidate
		tier   PathTier
		lat    uint32
		hasLat bool
	}
	out := make([]ranked, 0, len(candidates))
	for _, c := range candidates {
		tier := c.EffectiveTier()
		if policy.ForbidCoreSeed && tier == TierCoreSeedFallback && flowType != FlowJoin && flowType != FlowSignaling {
			continue
		}
		if enforcePrice && c.Price > maxPrice {
			continue
		}
		if c.LoadRatio >= 1.0 {
			continue
		}
		if policy.MaxLoadRatio > 0 && c.LoadRatio > policy.MaxLoadRatio {
			continue
		}
		if policy.MinBandwidthKbps > 0 && c.AdvertisedBps*8/1000 < policy.MinBandwidthKbps {
			continue
		}
		sample, hasSample := samples[c.PeerID]
		fresh := hasSample && now.Sub(sample.at) <= trustedLatencyMaxAge && !sample.at.After(now.Add(time.Minute))
		if policy.MaxLatencyMs > 0 {
			if !fresh || sample.ms > policy.MaxLatencyMs {
				continue
			}
		}
		lat := c.LatencyMs
		hasLat := c.LatencyMs > 0
		if fresh {
			lat = sample.ms
			hasLat = true
		}
		out = append(out, ranked{c: c, tier: tier, lat: lat, hasLat: hasLat})
	}

	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.tier != TierUnspecified && b.tier != TierUnspecified && a.tier != b.tier {
			return a.tier < b.tier
		}
		// Candidates without a valid latency sort after ones with latency.
		if a.hasLat != b.hasLat {
			return a.hasLat
		}
		if a.lat != b.lat {
			return a.lat < b.lat
		}
		if a.c.Price != b.c.Price {
			return a.c.Price < b.c.Price
		}
		if a.c.PeerID != b.c.PeerID {
			return a.c.PeerID < b.c.PeerID
		}
		return a.c.RelayID < b.c.RelayID
	})
	result := make([]RouteCandidate, 0, len(out))
	for _, q := range out {
		result = append(result, q.c)
	}
	return result, nil
}

// DefaultRouter is used by the package-level SelectRoutes helper.
var DefaultRouter = NewRouter(RoleLeaf)

// SelectRoutes delegates to DefaultRouter.
func SelectRoutes(ctx context.Context, flowType FlowType, targetPeer string, policy RoutePolicy) ([]RouteCandidate, error) {
	if DefaultRouter == nil {
		return nil, errors.New("routing: default router not initialized")
	}
	return DefaultRouter.SelectRoutes(ctx, flowType, targetPeer, policy)
}

// RegisterQuotaHook registers a hook on DefaultRouter.
func RegisterQuotaHook(hook QuotaHook) {
	DefaultRouter.RegisterQuotaHook(hook)
}
