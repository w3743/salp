package node

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"os"
	"path/filepath"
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
	// Replace the auto instance instead of leaking a second adapter: round 52
	// showed dual instances (leaked auto instance + listener instance) churn
	// peer events and split peering across two easytier identities.
	if d.fabric != nil && d.fabricAuto && d.stopFabric != nil {
		d.stopFabric()
		d.fabric, d.stopFabric = nil, nil
	}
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
	d.persistAutoListen(port)
	return port, nil
}

// autolistenState records that a desktop node configured auto-listen so the
// binding survives restarts (the configuration is otherwise in-memory only).
type autolistenState struct {
	Autolisten bool   `json:"autolisten"`
	Port       uint16 `json:"port,omitempty"`
}

func autolistenStatePath(dir string) string {
	return filepath.Join(dir, "autolisten.json")
}

func (d *Node) persistAutoListen(port uint16) {
	if d.cfg.DataDir == "" {
		return
	}
	b, err := json.Marshal(autolistenState{Autolisten: true, Port: port})
	if err != nil {
		return
	}
	_ = os.WriteFile(autolistenStatePath(d.cfg.DataDir), b, 0600)
}

// restoreAutoListenIfPersisted re-binds the auto-listen port after a restart
// when autolisten.json says the node had it configured. Gated like the
// endpoint: desktop mode, no manual shared fabric, no overlay mux up.
func (d *Node) restoreAutoListenIfPersisted(ctx context.Context) {
	if d.cfg.Mode != "desktop" || d.cfg.DataDir == "" {
		log.Printf("autolisten restore skipped: not a desktop node with a data dir")
		return
	}
	if os.Getenv("SALP_DISABLE_LAN_DISCOVERY") == "1" {
		log.Printf("autolisten restore skipped: SALP_DISABLE_LAN_DISCOVERY=1")
		return
	}
	raw, err := os.ReadFile(autolistenStatePath(d.cfg.DataDir))
	if err != nil {
		if os.IsNotExist(err) {
			log.Printf("autolisten restore skipped: no persisted autolisten state")
		} else {
			log.Printf("autolisten restore skipped: reading autolisten state: %v", err)
		}
		return
	}
	var st autolistenState
	if json.Unmarshal(raw, &st) != nil || !st.Autolisten {
		log.Printf("autolisten restore skipped: persisted state inactive or corrupt")
		return
	}
	d.privateMu.Lock()
	defer d.privateMu.Unlock()
	if (d.fabric != nil && !d.fabricAuto) || d.mux != nil {
		log.Printf("autolisten restore skipped: manual fabric or overlay mux already up")
		return
	}
	port, err := d.bootSharedFabricAutoListen(ctx, d.cfg)
	if err != nil {
		log.Printf("autolisten restore failed: %v", err)
		return
	}
	log.Printf("autolisten restored on port %d", port)
}

// Must hold privateMu. Starts a LAN-only shared fabric listener on the first
// available port in DefaultAutoListenPorts without requiring manual addresses.
func (d *Node) configureDesktopAutoListen(w http.ResponseWriter, r *http.Request) {
	// The original pre-join-only gate made autolisten effectively one-shot per
	// data directory: restorePrivateNetwork re-joins eagerly on every restart,
	// so a joined desktop node could never (re)configure it. The shared-fabric
	// conditions (manual fabric, or an overlay mux already up) are sufficient;
	// the private network coexists with the shared-fabric listener.
	if d.cfg.Mode != "desktop" || (d.fabric != nil && !d.fabricAuto) || d.mux != nil {
		http.Error(w, "auto-listen needs an unconfigured desktop shared fabric", 409)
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
	cands := reg.Candidates(time.Now())
	resp := map[string]any{
		"listen_port": port,
		"candidates":  cands,
	}
	// Operator diagnostic: an empty list is otherwise indistinguishable from
	// "discovery broken". Port-0 nodes emit beacons receivers drop (the
	// auto-listener is configure-before-join via /api/network/autolisten).
	if len(cands) == 0 {
		if port == 0 {
			resp["hint"] = "autolisten not configured on this node: on a desktop node run POST /api/network/autolisten to bind 11010-11012; beacons from nodes with listen_port 0 are dropped by receivers"
		} else {
			resp["hint"] = "no valid-port peer beacon seen on this subnet yet; peers must run with autolisten configured (POST /api/network/autolisten)"
		}
	}
	writeJSON(w, resp)
}
