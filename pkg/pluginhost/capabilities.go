package pluginhost

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"

	"github.com/w3743/salp/pkg/pluginhost/pb"
)

// ErrCapabilityDenied indicates a plugin requested a capability it was not
// granted or exceeded its granted scope.
var ErrCapabilityDenied = errors.New("pluginhost: capability denied")

// ErrQuotaDenied indicates a plugin exceeded its per-capability byte quota.
var ErrQuotaDenied = errors.New("pluginhost: capability quota exceeded")

// Capability types understood by the host.
const (
	CapNetDial        = "net:dial"
	CapNetListen      = "net:listen"
	CapMailboxPut     = "mailbox:put"
	CapMailboxPull    = "mailbox:pull"
	CapKVRW           = "kv:rw"
	CapUIMount        = "ui:mount"
	CapUILocalSite    = "ui:local_site"
	CapHTTPPublicSite = "http:public_site"
	CapCASRW          = "cas:rw"
	CapQuotaHook      = "quota:hook"
)

// CapabilityGuard is the host-side permission arbiter for all plugin
// CoreHost calls. It tracks user-granted capabilities, namespace bindings and
// per-plugin byte quotas.
type CapabilityGuard struct {
	mu     sync.RWMutex
	grants map[string]map[string][]string // pluginID -> capType -> scopes
	usage  map[string]map[string]int64    // pluginID -> capType -> used bytes
}

// NewCapabilityGuard creates an empty capability guard.
func NewCapabilityGuard() *CapabilityGuard {
	return &CapabilityGuard{
		grants: make(map[string]map[string][]string),
		usage:  make(map[string]map[string]int64),
	}
}

// Grant records the user-approved capabilities for pluginID. Granting again
// replaces the previous set.
func (g *CapabilityGuard) Grant(pluginID string, caps []*pb.Capability) error {
	if pluginID == "" {
		return fmt.Errorf("%w: empty plugin id", ErrCapabilityDenied)
	}
	grants := make(map[string][]string)
	for _, c := range caps {
		if c == nil || c.GetType() == "" {
			return fmt.Errorf("%w: empty capability type", ErrCapabilityDenied)
		}
		scope := c.GetScope()
		if scope == "*" {
			// Global wildcard: rule 1 authorizes everything; no prefix needed.
			grants[c.GetType()] = append(grants[c.GetType()], scope)
			continue
		}
		// SALP-M15: a wildcard scope keeps its explicit-prefix meaning, but an
		// empty prefix ("/" scopes with trailing "*") must carry a segment
		// boundary before the star to avoid sibling confusion.
		if strings.HasPrefix(scope, "/") && strings.HasSuffix(scope, "*") {
			prefix := strings.TrimSuffix(scope, "*")
			if prefix != "" && !strings.HasSuffix(prefix, "/") {
				return fmt.Errorf("%w: scope %q: path wildcard prefix must end with /", ErrCapabilityDenied, scope)
			}
		}
		grants[c.GetType()] = append(grants[c.GetType()], scope)
	}
	g.mu.Lock()
	g.grants[pluginID] = grants
	g.mu.Unlock()
	return nil
}

// Revoke removes all grants for pluginID.
func (g *CapabilityGuard) Revoke(pluginID string) {
	g.mu.Lock()
	delete(g.grants, pluginID)
	delete(g.usage, pluginID)
	g.mu.Unlock()
}

// Capabilities returns a copy of the granted capabilities for pluginID.
func (g *CapabilityGuard) Capabilities(pluginID string) []*pb.Capability {
	g.mu.RLock()
	defer g.mu.RUnlock()
	var out []*pb.Capability
	for typ, scopes := range g.grants[pluginID] {
		for _, scope := range scopes {
			out = append(out, &pb.Capability{Type: typ, Scope: scope})
		}
	}
	return out
}

// Authorize checks that pluginID holds capability capType with a scope
// covering requested. For protocol-scoped capabilities requested is a protocol
// ID (prefix match); for quota-scoped capabilities requested may be a byte
// count expression.
func (g *CapabilityGuard) Authorize(pluginID, capType, requested string) error {
	g.mu.RLock()
	defer g.mu.RUnlock()
	scopes, ok := g.grants[pluginID][capType]
	if !ok {
		return fmt.Errorf("%w: %s lacks %s", ErrCapabilityDenied, pluginID, capType)
	}
	for _, scope := range scopes {
		if scope == "*" || scope == requested {
			return nil
		}
		if strings.HasSuffix(scope, "*") && strings.HasPrefix(requested, strings.TrimSuffix(scope, "*")) {
			return nil
		}
		// Protocol prefix form: scope "/salp/official/im/" covers any suffix;
		// a scope without the trailing slash only covers siblings at a segment
		// boundary (SALP-M15): "/salp/official/im" must not authorize
		// "/salp/official/immutable/1.0".
		if strings.HasPrefix(scope, "/") && strings.HasPrefix(requested, scope) {
			if strings.HasSuffix(scope, "/") {
				return nil
			}
			if len(requested) > len(scope) && requested[len(scope)] == '/' {
				return nil
			}
		}
		// SALP-M3: a numeric scope doubles as access for its capability type
		// (quota-only grants stay usable); Consume enforces the byte cap.
		if _, err := strconv.ParseInt(strings.TrimSpace(scope), 10, 64); err == nil {
			return nil
		}
	}
	return fmt.Errorf("%w: %s lacks %s for %q", ErrCapabilityDenied, pluginID, capType, requested)
}

// NumericQuota returns the strictest explicit byte quota granted for
// pluginID/capType, or -1 when no numeric scope is granted (SALP-M3).
func (g *CapabilityGuard) NumericQuota(pluginID, capType string) int64 {
	g.mu.RLock()
	defer g.mu.RUnlock()
	limit := int64(-1)
	for _, scope := range g.grants[pluginID][capType] {
		if n, err := strconv.ParseInt(strings.TrimSpace(scope), 10, 64); err == nil {
			if limit < 0 || n < limit {
				limit = n
			}
		}
	}
	return limit
}

// CheckProtocol enforces both the trusted namespace rule and the capability
// grant for a network-facing protocol operation.
func (g *CapabilityGuard) CheckProtocol(pluginID string, tier pb.TrustTier, publisherPub []byte, capType, protocolID string) error {
	if err := EnforceNamespace(tier, publisherPub, protocolID); err != nil {
		return err
	}
	return g.Authorize(pluginID, capType, protocolID)
}

// Consume charges bytes against quota capabilities (for example "kv:rw" with
// scope "1048576") and rejects requests beyond the granted limit.
//
// The usage counter is in-memory only: a manager restart replays the
// persisted grants (limits) but resets usage to zero, so a numeric quota
// is re-spendable after a restart while its limit persists
// (SALP-M3 item 3, documented per the #113 deferral).
func (g *CapabilityGuard) Consume(pluginID, capType string, bytes int64) error {
	if bytes < 0 {
		return fmt.Errorf("%w: negative byte charge", ErrQuotaDenied)
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	scopes := g.grants[pluginID][capType]
	limit := int64(-1)
	for _, scope := range scopes {
		if n, err := strconv.ParseInt(strings.TrimSpace(scope), 10, 64); err == nil {
			if limit < 0 || n > limit {
				// Use the strictest explicit byte quota.
				if limit < 0 || n < limit {
					limit = n
				}
			}
		}
	}
	if limit < 0 {
		// Capability exists without a numeric quota: unlimited.
		if len(scopes) == 0 {
			return fmt.Errorf("%w: %s lacks %s", ErrQuotaDenied, pluginID, capType)
		}
		return nil
	}
	if g.usage[pluginID] == nil {
		g.usage[pluginID] = make(map[string]int64)
	}
	used := g.usage[pluginID][capType]
	if used+bytes > limit {
		return fmt.Errorf("%w: %s %s used=%d need=%d limit=%d", ErrQuotaDenied, pluginID, capType, used, bytes, limit)
	}
	g.usage[pluginID][capType] = used + bytes
	return nil
}

// Usage returns the recorded byte usage for a plugin/capability pair. It is
// volatile across manager restarts: only grants persist, the in-memory
// counter is not replayed.
func (g *CapabilityGuard) Usage(pluginID, capType string) int64 {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.usage[pluginID][capType]
}
