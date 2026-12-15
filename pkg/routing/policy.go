package routing

import "sync"

// PolicyStore stores per-flow RoutePolicy values with concurrency safety.
type PolicyStore struct {
	mu       sync.RWMutex
	policies map[FlowType]RoutePolicy
}

// NewPolicyStore creates an empty policy store.
func NewPolicyStore() *PolicyStore {
	return &PolicyStore{policies: make(map[FlowType]RoutePolicy)}
}

// Set installs the policy for a flow.
func (s *PolicyStore) Set(flow FlowType, policy RoutePolicy) {
	s.mu.Lock()
	s.policies[flow] = policy
	s.mu.Unlock()
}

// Get returns the policy for a flow and whether it was configured.
func (s *PolicyStore) Get(flow FlowType) (RoutePolicy, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	p, ok := s.policies[flow]
	return p, ok
}

// GetOrZero returns the configured policy or an unconstrained zero value.
func (s *PolicyStore) GetOrZero(flow FlowType) RoutePolicy {
	p, _ := s.Get(flow)
	return p
}
