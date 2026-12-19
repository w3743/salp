package node

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"

	"github.com/w3743/salp/pkg/transport"
	"github.com/w3743/salp/pkg/transport/discovery"
	"github.com/w3743/salp/pkg/transport/easytier"
)

// bootDesktopLAN binds only the address selected by the desktop network policy.
// The caller holds privateMu and must publish the endpoint only after saving settings.
// Explicit listeners and operator relay profiles never participate in fallback.
func (d *Node) bootDesktopLAN(cfg transport.GlobalMeshConfig, links []desktopLANLink) (netip.AddrPort, error) {
	prefix, err := selectDesktopLAN(links)
	local := prefix.Addr()
	if err != nil {
		return netip.AddrPort{}, err
	}
	if d.cfg.Mode != "desktop" || d.fabric != nil || d.privateNet != nil || d.mux != nil ||
		cfg.NetworkName != sharedFabricName || len(cfg.Listeners) != 0 || len(cfg.Peers) != 0 ||
		!local.Is4() || !local.IsPrivate() {
		return netip.AddrPort{}, errors.New("automatic LAN listener requires an unconfigured desktop and private IPv4 address")
	}
	var last error
	for port := uint16(discovery.LANPortFirst); port <= discovery.LANPortLast; port++ {
		endpoint := netip.AddrPortFrom(local, port)
		cfg.Listeners = []string{"tcp://" + endpoint.String()}
		last = d.bootSharedFabric(cfg)
		if last == nil {
			return endpoint, nil
		}
		if !errors.Is(last, easytier.ErrListenerInUse) {
			return netip.AddrPort{}, last
		}
	}
	return netip.AddrPort{}, fmt.Errorf("LAN ports 11010-11012 unavailable: %w", last)
}

// desktopLANLink describes a fresh OS snapshot. Unknown profile and adapter
// classifications default to false. A private IP alone cannot establish trust.
type desktopLANLink struct {
	index                    int
	flags                    net.Flags
	physical, privateProfile bool
	addresses                []netip.Prefix
}

var errLANUnavailable = errors.New("no unique active private physical LAN with a private IPv4 address")

func selectDesktopLAN(links []desktopLANLink) (netip.Prefix, error) {
	choice, err := selectLANInterface(links)
	return choice.prefix, err
}

type lanInterface struct {
	index  int
	prefix netip.Prefix
}

func selectLANInterface(links []desktopLANLink) (lanInterface, error) {
	var selected netip.Prefix
	var index int
	const required = net.FlagUp | net.FlagRunning | net.FlagBroadcast
	for _, link := range links {
		if link.index <= 0 || !link.physical || !link.privateProfile || link.flags&required != required || link.flags&(net.FlagLoopback|net.FlagPointToPoint) != 0 {
			continue
		}
		for _, ip := range link.addresses {
			if !ip.IsValid() || !ip.Addr().Is4() || !ip.Addr().IsPrivate() {
				continue
			}
			if selected.IsValid() && (index != link.index || selected != ip) {
				return lanInterface{}, errLANUnavailable
			}
			selected, index = ip, link.index
		}
	}
	if !selected.IsValid() {
		return lanInterface{}, errLANUnavailable
	}
	return lanInterface{index, selected}, nil
}

var readDesktopLANLinks = desktopLANLinks

func (d *Node) startConfiguredFabric(ctx context.Context, cfg transport.GlobalMeshConfig, lan bool) error {
	if !lan {
		return d.bootSharedFabric(cfg)
	}
	links, err := readDesktopLANLinks(ctx)
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	endpoint, err := d.bootDesktopLAN(cfg, links)
	if err != nil {
		return err
	}
	d.lanEndpoint = endpoint.String()
	return nil
}
