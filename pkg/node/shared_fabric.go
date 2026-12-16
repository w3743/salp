package node

import (
	"context"
	"errors"
	"net/netip"

	"github.com/w3743/salp/pkg/transport"
	"github.com/w3743/salp/pkg/transport/easytier"
)

// sharedFabricName is a rendezvous namespace, not an authentication boundary.
const sharedFabricName = "salp-public-v1"

var sharedFabricRange = netip.MustParsePrefix("100.64.0.0/10")

func fabricAddr(s string) (netip.Addr, error) {
	ip, err := netip.ParseAddr(s)
	if err != nil || !sharedFabricRange.Contains(ip) ||
		ip == sharedFabricRange.Addr() || ip == netip.MustParseAddr("100.127.255.255") {
		return netip.Addr{}, errors.New("shared fabric requires an assigned IPv4 address within 100.64.0.0/10")
	}
	return ip, nil
}

func (cfg Config) sharedFabricConfig() (transport.GlobalMeshConfig, error) {
	if cfg.NetworkName != "" || cfg.NetworkSecret != "" || cfg.AdmissionCertFile != "" {
		return transport.GlobalMeshConfig{}, errors.New("shared fabric cannot be combined with a manually configured overlay")
	}
	ip, err := fabricAddr(cfg.SharedFabricIPv4)
	if err != nil {
		return transport.GlobalMeshConfig{}, err
	}
	if !cfg.SharedFabricListen && len(cfg.Peers) == 0 {
		return transport.GlobalMeshConfig{}, errors.New("shared fabric requires at least one locally configured bootstrap peer")
	}
	fabric := transport.GlobalMeshConfig{
		NetworkName: sharedFabricName,
		IPv4:        netip.PrefixFrom(ip, sharedFabricRange.Bits()).String(),
		Peers:       append([]string(nil), cfg.Peers...),
	}
	if cfg.SharedFabricListen {
		fabric.Listeners = []string{"tcp://0.0.0.0:11010"}
	}
	return fabric, nil
}

var sharedFabricBackend = func() transport.OverlayBackend { return easytier.NewAdapter() }

func (d *Node) bootSharedFabric(cfg transport.GlobalMeshConfig) error {
	backend := sharedFabricBackend()
	ctx, cancel := context.WithCancel(context.Background())
	if err := backend.Start(ctx, cfg); err != nil {
		cancel()
		return err
	}
	d.fabric = borrowedFabric{OverlayBackend: backend, ctx: ctx}
	d.stopFabric = func() {
		cancel()
		_ = backend.Close()
	}
	return nil
}

// A private mux owns its listener and TLS, but not the already-running fabric.
// A failed join must not stop connectivity for the public transport.
type borrowedFabric struct {
	transport.OverlayBackend
	ctx context.Context
}

func (b borrowedFabric) Start(context.Context, transport.GlobalMeshConfig) error {
	return b.ctx.Err()
}
func (b borrowedFabric) Close() error { return nil }

func (d *Node) validatePrivateTransport(p privateNetwork) error {
	if p.FabricAddress != "" && d.fabric == nil {
		return errors.New("this private profile requires a locally configured shared fabric")
	}
	if p.FabricAddress == "" && d.fabric != nil {
		return errors.New("standalone private profiles require a separate data directory without the shared fabric")
	}
	return nil
}
