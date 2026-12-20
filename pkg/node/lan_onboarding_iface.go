package node

import (
	"net/netip"
	"sort"
	"strings"
)

// LANInterfaceInfo describes one candidate IPv4 interface for same-subnet
// onboarding discovery.
type LANInterfaceInfo struct {
	Name   string
	Prefix netip.Prefix
	Up     bool
	Public bool // true if the OS marks this profile as a public/untrusted network
}

// AllowLANBroadcast reports whether automatic onboarding discovery may send or
// accept beacons on info. Public networks, loopback, link-local, unspecified,
// and non-RFC1918 addresses are always denied.
func AllowLANBroadcast(info LANInterfaceInfo) bool {
	if !info.Up || info.Public || strings.TrimSpace(info.Name) == "" {
		return false
	}
	if !info.Prefix.IsValid() || !info.Prefix.Addr().Is4() {
		return false
	}
	if info.Prefix.Bits() <= 0 || info.Prefix.Bits() > 30 {
		return false
	}
	return isPrivateLANIPv4(info.Prefix.Addr())
}

// LANInterfaceDiff reports which discovery loops should be stopped or started
// after a network interface change (e.g., switching from Ethernet to Wi-Fi or
// moving to a public network).
type LANInterfaceDiff struct {
	Start []LANInterfaceInfo
	Stop  []string
}

// LANInterfaceTracker maintains the active set of eligible discovery interfaces
// so transitions stop old loops before starting new ones with zero duplicates.
type LANInterfaceTracker struct {
	active map[string]netip.Prefix
}

// NewLANInterfaceTracker creates an empty interface tracker.
func NewLANInterfaceTracker() *LANInterfaceTracker {
	return &LANInterfaceTracker{active: make(map[string]netip.Prefix)}
}

// Update reconciles the eligible private interfaces from snapshot against the
// currently active set and returns deterministic Start/Stop actions.
func (t *LANInterfaceTracker) Update(snapshot []LANInterfaceInfo) LANInterfaceDiff {
	desired := make(map[string]LANInterfaceInfo)
	for _, info := range snapshot {
		name := strings.TrimSpace(info.Name)
		if !AllowLANBroadcast(info) {
			continue
		}
		info.Name = name
		info.Prefix = info.Prefix.Masked()
		desired[name] = info
	}

	var diff LANInterfaceDiff
	for name, oldPrefix := range t.active {
		next, ok := desired[name]
		if !ok || next.Prefix != oldPrefix {
			diff.Stop = append(diff.Stop, name)
			delete(t.active, name)
		}
	}
	for name, info := range desired {
		if _, running := t.active[name]; !running {
			diff.Start = append(diff.Start, info)
			t.active[name] = info.Prefix
		}
	}
	sort.Strings(diff.Stop)
	sort.Slice(diff.Start, func(i, j int) bool { return diff.Start[i].Name < diff.Start[j].Name })
	return diff
}
