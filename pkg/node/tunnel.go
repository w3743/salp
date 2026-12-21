package node

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/w3743/salp/pkg/identity"
	"github.com/w3743/salp/pkg/transport"
	"github.com/w3743/salp/plugins/tunnel"
)

// TunnelConfig configures the Phase 1 userspace TCP/UDP port-forwarding and
// directed discovery-broadcast relay service. Forwarded targets are restricted
// strictly to IPv4 loopback (127.0.0.1).
type TunnelConfig struct {
	Enabled              bool              `json:"enabled,omitempty"`
	Targets              map[string]string `json:"targets,omitempty"`
	UDPTargets           map[string]string `json:"udp_targets,omitempty"`
	DatagramBind         string            `json:"datagram_bind,omitempty"`
	MaxDatagramBytes     int               `json:"max_datagram_bytes,omitempty"`
	UDPRateLimitPerPeer  int               `json:"udp_rate_limit_per_peer,omitempty"`
	BroadcastEnabled     bool              `json:"broadcast_enabled,omitempty"`
	BroadcastPorts       []uint16          `json:"broadcast_ports,omitempty"`
	BroadcastRatePerPeer int               `json:"broadcast_rate_per_peer,omitempty"`
	BroadcastDedupWindow string            `json:"broadcast_dedup_window,omitempty"`
}

func (c TunnelConfig) active() bool {
	return c.Enabled || len(c.Targets) > 0 || len(c.UDPTargets) > 0 || c.BroadcastEnabled || len(c.BroadcastPorts) > 0
}

// Validate checks that all configured TCP and UDP targets strictly bind
// 127.0.0.1:<port> and that optional datagram/broadcast parameters are valid.
func (c TunnelConfig) Validate() error {
	for name, addr := range c.Targets {
		if strings.TrimSpace(name) == "" {
			return errors.New("tunnel: empty tcp target name")
		}
		if err := tunnel.ValidateLoopbackTarget(addr); err != nil {
			return fmt.Errorf("tunnel: tcp target %q: %w", name, err)
		}
	}
	for name, addr := range c.UDPTargets {
		if strings.TrimSpace(name) == "" {
			return errors.New("tunnel: empty udp target name")
		}
		if err := tunnel.ValidateLoopbackTarget(addr); err != nil {
			return fmt.Errorf("tunnel: udp target %q: %w", name, err)
		}
	}
	if c.MaxDatagramBytes < 0 || c.MaxDatagramBytes > transport.MaxDatagramPayload {
		return fmt.Errorf("tunnel: max_datagram_bytes %d out of range", c.MaxDatagramBytes)
	}
	if strings.TrimSpace(c.BroadcastDedupWindow) != "" {
		d, err := time.ParseDuration(strings.TrimSpace(c.BroadcastDedupWindow))
		if err != nil || d <= 0 {
			return fmt.Errorf("tunnel: invalid broadcast_dedup_window %q", c.BroadcastDedupWindow)
		}
	}
	return nil
}

func (c TunnelConfig) broadcastConfig() (tunnel.BroadcastRelayConfig, error) {
	var dedup time.Duration
	if strings.TrimSpace(c.BroadcastDedupWindow) != "" {
		d, err := time.ParseDuration(strings.TrimSpace(c.BroadcastDedupWindow))
		if err != nil || d <= 0 {
			return tunnel.BroadcastRelayConfig{}, fmt.Errorf("tunnel: invalid broadcast_dedup_window %q", c.BroadcastDedupWindow)
		}
		dedup = d
	}
	return tunnel.BroadcastRelayConfig{
		Enabled:      c.BroadcastEnabled || len(c.BroadcastPorts) > 0,
		AllowedPorts: append([]uint16(nil), c.BroadcastPorts...),
		DedupWindow:  dedup,
		RatePerPeer:  c.BroadcastRatePerPeer,
	}, nil
}

// buildPrivateTunnelService constructs and registers the tunnel service on a
// private network StreamMux, binding Authorize strictly to the private
// network's AdmissionCert trust store and CRL revocation state.
func (d *Node) buildPrivateTunnelService(m *transport.Mux, n privateNetwork, trust *identity.TrustStore, crl *privateCRL) (*tunnel.Service, error) {
	if !d.cfg.Tunnel.active() {
		return nil, nil
	}
	if err := d.cfg.Tunnel.Validate(); err != nil {
		return nil, err
	}
	bcastCfg, err := d.cfg.Tunnel.broadcastConfig()
	if err != nil {
		return nil, err
	}
	var dt transport.DatagramTransport
	if candidate, ok := d.fabric.(transport.DatagramTransport); ok {
		dt = candidate
	}
	if d.cfg.Tunnel.Enabled && len(d.cfg.Tunnel.Targets) == 0 && len(d.cfg.Tunnel.UDPTargets) == 0 && dt == nil && !bcastCfg.Enabled {
		// Allow enabled-with-no-targets nodes to start cleanly and accept
		// dynamic loopback targets later via /api/tunnel/targets.
		bcastCfg.Enabled = false
	}
	authorize := func(peerID string) bool {
		if peerID == "" || trust == nil {
			return false
		}
		d.privateMu.Lock()
		closing := d.closing
		pn := d.privateNet
		d.privateMu.Unlock()
		if closing || pn == nil || pn.ID != n.ID {
			return false
		}
		return !trust.IsRevokedPeer(peerID, nil)
	}
	// Ensure NewService accepts Enabled=true even before any target is added.
	tcfg := tunnel.Config{
		Targets:          d.cfg.Tunnel.Targets,
		UDPTargets:       d.cfg.Tunnel.UDPTargets,
		Authorize:        authorize,
		Datagrams:        dt,
		DatagramBind:     d.cfg.Tunnel.DatagramBind,
		MaxDatagramBytes: d.cfg.Tunnel.MaxDatagramBytes,
		UDPRateLimit:     d.cfg.Tunnel.UDPRateLimitPerPeer,
		BroadcastRelay:   bcastCfg,
	}
	if len(tcfg.Targets) == 0 && len(tcfg.UDPTargets) == 0 && tcfg.Datagrams == nil && !tcfg.BroadcastRelay.Enabled {
		return nil, nil
	}
	svc, err := tunnel.NewService(tcfg)
	if err != nil {
		return nil, err
	}
	if err := m.RegisterProtocol(tunnel.ProtocolTunnel, svc.HandleStream); err != nil {
		_ = svc.Close()
		return nil, err
	}
	if crl != nil {
		crl.addOnRevoke(func(peerID string) {
			svc.RevokePeer(peerID)
		})
	}
	return svc, nil
}

// buildOverlayTunnelService registers the tunnel service on a manually
// configured (non-public-fabric) overlay mux. Public-group networks are always
// refused.
func (d *Node) buildOverlayTunnelService(m *transport.Mux, networkName string, trust *identity.TrustStore) (*tunnel.Service, error) {
	if !d.cfg.Tunnel.active() || networkName == "" || networkName == sharedFabricName {
		return nil, nil
	}
	if err := d.cfg.Tunnel.Validate(); err != nil {
		return nil, err
	}
	bcastCfg, err := d.cfg.Tunnel.broadcastConfig()
	if err != nil {
		return nil, err
	}
	var dt transport.DatagramTransport
	if candidate, ok := m.Backend().(transport.DatagramTransport); ok {
		dt = candidate
	}
	authorize := func(peerID string) bool {
		if peerID == "" || trust == nil {
			return false
		}
		d.privateMu.Lock()
		closing := d.closing
		d.privateMu.Unlock()
		if closing {
			return false
		}
		return !trust.IsRevokedPeer(peerID, nil)
	}
	tcfg := tunnel.Config{
		Targets:          d.cfg.Tunnel.Targets,
		UDPTargets:       d.cfg.Tunnel.UDPTargets,
		Authorize:        authorize,
		Datagrams:        dt,
		DatagramBind:     d.cfg.Tunnel.DatagramBind,
		MaxDatagramBytes: d.cfg.Tunnel.MaxDatagramBytes,
		UDPRateLimit:     d.cfg.Tunnel.UDPRateLimitPerPeer,
		BroadcastRelay:   bcastCfg,
	}
	if len(tcfg.Targets) == 0 && len(tcfg.UDPTargets) == 0 && tcfg.Datagrams == nil && !tcfg.BroadcastRelay.Enabled {
		return nil, nil
	}
	svc, err := tunnel.NewService(tcfg)
	if err != nil {
		return nil, err
	}
	if err := m.RegisterProtocol(tunnel.ProtocolTunnel, svc.HandleStream); err != nil {
		_ = svc.Close()
		return nil, err
	}
	return svc, nil
}

// TunnelService returns the active tunnel service, if configured and started.
func (d *Node) TunnelService() *tunnel.Service {
	d.privateMu.Lock()
	defer d.privateMu.Unlock()
	return d.tunnelSvc
}

func (d *Node) handleTunnelStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	d.privateMu.Lock()
	svc := d.tunnelSvc
	hasPrivate := d.privateNet != nil || (d.cfg.NetworkName != "" && d.cfg.NetworkName != sharedFabricName)
	enabled := d.cfg.Tunnel.active()
	d.privateMu.Unlock()
	out := map[string]any{
		"enabled":         enabled,
		"private_network": hasPrivate,
		"active":          svc != nil,
		"protocol":        tunnel.ProtocolTunnel,
	}
	if svc != nil {
		out["status"] = svc.Status()
	}
	writeJSON(w, out)
}

func (d *Node) handleTunnelTargets(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Targets    map[string]string `json:"targets"`
		UDPTargets map[string]string `json:"udp_targets"`
	}
	if err := onboardingJSON(w, r, &req); err != nil {
		http.Error(w, "invalid tunnel targets request", http.StatusBadRequest)
		return
	}
	candidate := d.cfg.Tunnel
	candidate.Targets = req.Targets
	candidate.UDPTargets = req.UDPTargets
	if err := candidate.Validate(); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	d.privateMu.Lock()
	svc := d.tunnelSvc
	pm := d.privateMux
	pn := d.privateNet
	pt := d.privateTrust
	crl := d.privateCRL
	d.cfg.Tunnel.Targets = req.Targets
	d.cfg.Tunnel.UDPTargets = req.UDPTargets
	d.privateMu.Unlock()
	if svc != nil {
		if err := svc.SetTargets(req.Targets, req.UDPTargets); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
	} else if pm != nil && pn != nil && pt != nil {
		created, err := d.buildPrivateTunnelService(pm, *pn, pt, crl)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if created != nil {
			d.privateMu.Lock()
			if d.tunnelSvc == nil && !d.closing {
				d.tunnelSvc = created
				svc = created
				created = nil
			} else {
				svc = d.tunnelSvc
			}
			d.privateMu.Unlock()
			if created != nil {
				_ = created.Close()
			}
		}
	}
	writeJSON(w, map[string]any{
		"ok":          true,
		"tcp_targets": len(req.Targets),
		"udp_targets": len(req.UDPTargets),
		"active":      svc != nil,
	})
}

// StartTunnelDatagrams starts the active tunnel service's datagram socket if
// configured with a DatagramTransport.
func (d *Node) StartTunnelDatagrams(ctx context.Context) error {
	svc := d.TunnelService()
	if svc == nil {
		return errors.New("tunnel service not active")
	}
	return svc.StartDatagrams(ctx)
}

// handleTunnelDialEcho is a client-side diagnostic and acceptance hook: the
// node dials a peer through the tunnel protocol and echoes one exchange, so
// dual-machine acceptance and UI diagnostics can exercise tunnel.Client and
// tunnel.OpenUDPSession without embedding Go. Admin scope (default).
func (d *Node) handleTunnelDialEcho(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		PeerID  string `json:"peer_id"`
		Target  string `json:"target"`
		Proto   string `json:"proto"`
		Payload string `json:"payload"`
	}
	if err := onboardingJSON(w, r, &req); err != nil {
		http.Error(w, "invalid tunnel dial-echo request", http.StatusBadRequest)
		return
	}
	if req.PeerID == "" || req.Target == "" {
		http.Error(w, "peer_id and target are required", http.StatusBadRequest)
		return
	}
	proto := strings.ToLower(strings.TrimSpace(req.Proto))
	if proto == "" {
		proto = "tcp"
	}
	d.privateMu.Lock()
	pmux := d.privateMux
	fabric := d.fabric
	if pmux == nil {
		// Public-only or unjoined nodes fall back to the overlay mux so the
		// attempt reaches the remote and is rejected at its admission layer
		// (design §4 T1) instead of failing locally.
		pmux = d.mux
	}
	d.privateMu.Unlock()
	if pmux == nil {
		http.Error(w, "tunnel dial requires an active overlay mux", http.StatusConflict)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	switch proto {
	case "tcp":
		stream, err := tunnel.Client(ctx, pmux, req.PeerID, req.Target)
		if err != nil {
			http.Error(w, "tunnel dial: "+err.Error(), http.StatusBadGateway)
			return
		}
		defer stream.Close()
		if req.Payload != "" {
			if _, err := stream.Write([]byte(req.Payload + "\n")); err != nil {
				http.Error(w, "tunnel write: "+err.Error(), http.StatusBadGateway)
				return
			}
		}
		line, err := bufio.NewReader(stream).ReadString('\n')
		if err != nil && line == "" {
			http.Error(w, "tunnel read: "+err.Error(), http.StatusBadGateway)
			return
		}
		writeJSON(w, map[string]any{"ok": true, "proto": "tcp", "echo": line, "echo_bytes": len(line)})
	case "udp":
		dt, ok := fabric.(transport.DatagramTransport)
		if !ok {
			http.Error(w, "datagram transport unavailable on this fabric", http.StatusNotImplemented)
			return
		}
		sess, err := tunnel.OpenUDPSession(ctx, pmux, dt, req.PeerID, req.Target, "")
		if err != nil {
			http.Error(w, "udp session: "+err.Error(), http.StatusBadGateway)
			return
		}
		defer sess.Close()
		if req.Payload != "" {
			if err := sess.Write(ctx, []byte(req.Payload)); err != nil {
				http.Error(w, "udp write: "+err.Error(), http.StatusBadGateway)
				return
			}
		}
		buf := make([]byte, 65536)
		n, _, err := sess.Read(ctx, buf)
		if err != nil && n == 0 {
			http.Error(w, "udp read: "+err.Error(), http.StatusBadGateway)
			return
		}
		writeJSON(w, map[string]any{"ok": true, "proto": "udp", "echo": string(buf[:n]), "echo_bytes": n})
	default:
		http.Error(w, "proto must be tcp or udp", http.StatusBadRequest)
	}
}
