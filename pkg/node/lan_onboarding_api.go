package node

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/w3743/salp/pkg/transport"
)

func (d *Node) ensureLANOnboardRegistry() *LANOnboardRegistry {
	if d.lanOnboard == nil {
		selfID := ""
		if d.ident != nil {
			selfID = d.ident.PeerID
		}
		d.lanOnboard = NewLANOnboardRegistry(selfID)
	}
	return d.lanOnboard
}

// bootSharedFabricAutoListen attempts to bind the shared fabric listener across
// DefaultAutoListenPorts (11010, 11011, 11012). It enables ExclusiveListeners
// so the embedded core enforces exclusive binding (SO_EXCLUSIVEADDRUSE on
// Windows, SO_REUSEPORT disabled on Unix) and reports the actual bind result
// and underlying conflict error. It only advances on confirmed address-in-use
// conflicts and never terminates external processes.
func (d *Node) bootSharedFabricAutoListen(ctx context.Context, cfg Config) (uint16, error) {
	cfg.SharedFabricListen = true
	if cfg.SharedFabricIPv4 == "" && d.ident != nil {
		cfg.SharedFabricIPv4 = defaultFabricIPv4(d.ident.PeerID)
	}
	d.fabricListenPort = 0
	port, err := tryListenWithFallback(ctx, DefaultAutoListenPorts, func(_ context.Context, p uint16) error {
		fabricCfg, cfgErr := cfg.sharedFabricConfigWithPort(p)
		if cfgErr != nil {
			return cfgErr
		}
		fabricCfg.ExclusiveListeners = true
		return d.bootSharedFabric(fabricCfg)
	})
	if err != nil {
		d.fabricListenPort = 0
		return 0, err
	}
	d.fabricListenPort = port
	d.fabricIPv4 = cfg.SharedFabricIPv4
	d.fabricAuto = false
	if d.lanOnboardNotify != nil {
		select {
		case d.lanOnboardNotify <- struct{}{}:
		default:
		}
	}
	return port, nil
}

// Must hold privateMu. Starts a LAN-only shared fabric listener on the first
// available port in DefaultAutoListenPorts without requiring manual addresses.
func (d *Node) configureDesktopAutoListen(w http.ResponseWriter, r *http.Request) {
	if d.cfg.Mode != "desktop" || (d.fabric != nil && !d.fabricAuto) || d.privateNet != nil || d.mux != nil {
		http.Error(w, "auto-listen is only available before joining on an unconfigured desktop", 409)
		return
	}
	if d.fabric != nil && d.fabricAuto && d.stopFabric != nil {
		d.stopFabric()
		d.fabric, d.stopFabric = nil, nil
	}
	cfg := d.cfg
	cfg.Peers = nil
	cfg.SharedFabricListen = true
	cfg.SharedFabricIPv4 = defaultFabricIPv4(d.ident.PeerID)
	port, err := d.bootSharedFabricAutoListen(r.Context(), cfg)
	if err != nil {
		code := autoListenFailureCode(err)
		reportPrivateFailure(w, "autolisten", code, err)
		return
	}
	writeJSON(w, map[string]any{
		"configured":  true,
		"listen_port": port,
		"fabric_ipv4": d.fabricIPv4,
	})
}

func autoListenFailureCode(err error) string {
	switch {
	case errors.Is(err, ErrAutoListenExhausted):
		return "ports_exhausted"
	case isPermissionError(err):
		return "permission_denied"
	case errors.Is(err, transport.ErrListenerStateUnknown):
		return "listen_state_unknown"
	default:
		return "transport_failed"
	}
}

func (d *Node) handleNearbyCandidates(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", 405)
		return
	}
	d.privateMu.Lock()
	reg := d.ensureLANOnboardRegistry()
	port := d.fabricListenPort
	d.privateMu.Unlock()
	writeJSON(w, map[string]any{
		"listen_port": port,
		"candidates":  reg.Candidates(time.Now()),
	})
}
