// Command salpd is the cross-platform headless Salp backbone/edge-relay/leaf daemon.
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"google.golang.org/protobuf/encoding/protojson"

	"github.com/w3743/salp/pkg/cas"
	"github.com/w3743/salp/pkg/gateway"
	"github.com/w3743/salp/pkg/identity"
	"github.com/w3743/salp/pkg/mailbox"
	"github.com/w3743/salp/pkg/pluginhost"
	"github.com/w3743/salp/pkg/pluginhost/pb"
	"github.com/w3743/salp/pkg/routing"
	"github.com/w3743/salp/pkg/sealer"
	"github.com/w3743/salp/pkg/transport"
	"github.com/w3743/salp/pkg/transport/easytier"
	"github.com/w3743/salp/pkg/transport/ipv6"
	"github.com/w3743/salp/pkg/updater"
	"github.com/w3743/salp/plugins/ledger"
	"github.com/w3743/salp/plugins/webui"
)

// DefaultFallbackMirrors lists multi-provider free public static hosting endpoints
// (Cloudflare Pages, GitHub Pages, GitLab Pages) polled ONLY when P2P self-update
// is unreachable or manually forced via `salpctl update --fallback`.
var DefaultFallbackMirrors = []string{
	"https://salp-fallback.pages.dev/official-fallback.json",
	"https://w3743.github.io/salp/official-fallback.json",
	"https://w3743.gitlab.io/salp/official-fallback.json",
}

// Config is the salpd JSON configuration file format.
type Config struct {
	Role            string   `json:"role"` // "auto" | "leaf" | "edge_relay" | "core_seed" | "relay"
	NetworkName     string   `json:"network_name"`
	NetworkSecret   string   `json:"network_secret"`
	Peers           []string `json:"peers"`
	OverlayPort     uint16   `json:"overlay_port"`
	APIPort         int      `json:"api_port"`
	DataDir         string   `json:"data_dir"`
	RootPublicKeys  []string `json:"root_public_keys"`
	AllowLAN        bool     `json:"allow_lan"`
	MaxRelayRatio   float64  `json:"max_relay_ratio"`
	CoreSequence    uint64   `json:"core_sequence"`
	FallbackMirrors []string `json:"fallback_mirrors"`
	SyncPeers       []string `json:"sync_peers,omitempty"`
	SyncIntervalSec int      `json:"sync_interval_sec,omitempty"`
}

type daemon struct {
	cfg         Config
	sealer      sealer.Sealer
	ident       *identity.NodeIdentity
	mux         *transport.Mux
	manager     *pluginhost.Manager
	mailbox     *mailbox.Store
	router      *routing.Router
	shaper      *routing.IdleUploadShaper
	netProf     transport.ConnectivityProfile
	casStore    *cas.Store
	casSwarm    *cas.SwarmFetcher
	gateway     *gateway.Gateway
	shell       *webui.Shell
	ledger      *ledger.Service
	fallback    *updater.FallbackClient
	trust       *identity.TrustStore
	community   *updater.IndexStore
	official    *updater.OfficialIndexStore
	revocations *updater.RevocationStore
	chunks      *updater.ChunkStore
	slots       *updater.PluginSlotStore
	started     time.Time
	mu          sync.RWMutex
}

func main() {
	cfgPath := flag.String("config", "", "path to salpd JSON config")
	roleFlag := flag.String("role", "", "override role: auto, leaf, edge_relay, core_seed, or relay")
	dataDir := flag.String("data-dir", "", "override data directory")
	apiPort := flag.Int("api-port", 0, "override API port")
	flag.Parse()

	cfg, err := loadConfig(*cfgPath)
	if err != nil {
		log.Fatalf("salpd: config: %v", err)
	}
	if *roleFlag != "" {
		cfg.Role = *roleFlag
	}
	if *dataDir != "" {
		cfg.DataDir = *dataDir
	}
	if *apiPort != 0 {
		cfg.APIPort = *apiPort
	}
	d, err := newDaemon(cfg)
	if err != nil {
		log.Fatalf("salpd: init: %v", err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := d.run(ctx); err != nil && !errors.Is(err, context.Canceled) {
		log.Fatalf("salpd: run: %v", err)
	}
}

func loadConfig(path string) (Config, error) {
	cfg := Config{
		Role:            "auto",
		OverlayPort:     8800,
		APIPort:         8848,
		AllowLAN:        true,
		MaxRelayRatio:   0.30,
		FallbackMirrors: append([]string(nil), DefaultFallbackMirrors...),
	}
	if path != "" {
		raw, err := os.ReadFile(path)
		if err != nil {
			return cfg, err
		}
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return cfg, err
		}
	}
	if cfg.DataDir == "" {
		dir, err := os.UserConfigDir()
		if err != nil {
			return cfg, err
		}
		cfg.DataDir = filepath.Join(dir, "salp", "salpd")
	}
	if cfg.Role != "auto" {
		if err := routing.NodeRole(cfg.Role).Validate(); err != nil {
			return cfg, err
		}
	}
	return cfg, nil
}

func newDaemon(cfg Config) (*daemon, error) {
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return nil, err
	}
	seal, err := sealer.NewPlatformSealer(sealer.SealerConfig{Dir: filepath.Join(cfg.DataDir, "sealer")})
	if err != nil {
		return nil, err
	}
	ident, err := identity.LoadOrInitIdentity(seal, filepath.Join(cfg.DataDir, "identity"))
	if err != nil {
		return nil, err
	}
	var roots []ed25519.PublicKey
	for _, s := range cfg.RootPublicKeys {
		raw, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(s))
		if err != nil || len(raw) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("invalid root public key %q", s)
		}
		roots = append(roots, ed25519.PublicKey(raw))
	}
	trust := identity.NewTrustStore()
	for _, r := range roots {
		_ = trust.AddRoot(r)
	}
	store, err := mailbox.NewStore(filepath.Join(cfg.DataDir, "mailbox"))
	if err != nil {
		return nil, err
	}
	manager, err := pluginhost.NewManager(filepath.Join(cfg.DataDir, "plugins"), trust)
	if err != nil {
		return nil, err
	}
	communityGuard := updater.NewCommunityGuard(trust, updater.CommunityLimits{})
	communityStore, err := updater.OpenIndexStore(filepath.Join(cfg.DataDir, "community-index"), communityGuard)
	if err != nil {
		return nil, err
	}
	chunkStore, err := updater.OpenChunkStore(filepath.Join(cfg.DataDir, "chunks"), 4<<20)
	if err != nil {
		return nil, err
	}
	officialStore, err := updater.OpenOfficialIndexStore(filepath.Join(cfg.DataDir, "official-index"), trust)
	if err != nil {
		return nil, err
	}
	revocationStore, err := updater.OpenRevocationStore(filepath.Join(cfg.DataDir, "revocations"), trust)
	if err != nil {
		return nil, err
	}
	slotStore, err := updater.OpenPluginSlotStore(filepath.Join(cfg.DataDir, "slots"))
	if err != nil {
		return nil, err
	}
	casStore, err := cas.OpenStore(filepath.Join(cfg.DataDir, "cas"), cas.DefaultBlockSize)
	if err != nil {
		return nil, err
	}
	casSwarm := cas.NewSwarmFetcher(casStore, nil, 8)

	netProf, autoRole, _ := transport.EvaluateNodeGrade(context.Background(), cfg.Peers)
	effectiveRole := routing.NodeRole(cfg.Role)
	if cfg.Role == "" || cfg.Role == "auto" {
		effectiveRole = autoRole
		cfg.Role = string(effectiveRole)
	}
	rtr := routing.NewRouter(effectiveRole)
	shaper := routing.NewIdleUploadShaper(netProf.MeasuredUpBps, cfg.MaxRelayRatio)
	rtr.RegisterQuotaHook(shaper)
	ledgerSvc := ledger.NewService(ledger.NewLedger())
	rtr.RegisterQuotaHook(ledgerSvc.Ledger)
	shell := webui.NewShell(ident.PeerID)
	_ = shell.Mount(webui.MountedPlugin{
		PluginID: "ledger", Name: "Salp Ledger", Version: "1.0.0",
		TrustTier: pb.TrustTier_TRUST_TIER_OFFICIAL, Handler: ledgerSvc,
	})

	mirrors := cfg.FallbackMirrors
	if len(mirrors) == 0 {
		mirrors = append([]string(nil), DefaultFallbackMirrors...)
	}
	fbClient := &updater.FallbackClient{
		Trust:      trust,
		Mirrors:    mirrors,
		StageDir:   filepath.Join(cfg.DataDir, "fallback-stage"),
		ChunkStore: chunkStore,
	}

	m := &daemon{
		cfg:         cfg,
		sealer:      seal,
		ident:       ident,
		manager:     manager,
		mailbox:     store,
		router:      rtr,
		shaper:      shaper,
		netProf:     netProf,
		casStore:    casStore,
		casSwarm:    casSwarm,
		shell:       shell,
		ledger:      ledgerSvc,
		fallback:    fbClient,
		trust:       trust,
		community:   communityStore,
		official:    officialStore,
		revocations: revocationStore,
		chunks:      chunkStore,
		slots:       slotStore,
		started:     time.Now(),
	}
	if cfg.NetworkName != "" {
		adapter := easytier.NewAdapter()
		m.mux = transport.NewStreamMux(adapter, cfg.OverlayPort)
		if err := m.mux.Start(context.Background(), transport.GlobalMeshConfig{
			NetworkName:   cfg.NetworkName,
			NetworkSecret: cfg.NetworkSecret,
			Peers:         cfg.Peers,
			IPv4:          "",
			Hostname:      "salpd-" + ident.PeerID[:8],
		}); err != nil {
			return nil, err
		}
		_ = m.mux.RegisterProtocol(identity.JoinRelayProtocolID, func(ctx context.Context, stream transport.Stream) error {
			return identity.HandleJoinRelayStream(ctx, stream)
		})
		_ = m.mux.RegisterProtocol(updater.CommunityIndexProtocolID, func(ctx context.Context, stream transport.Stream) error {
			return m.community.HandleGossipStream(ctx, stream)
		})
		_ = m.mux.RegisterProtocol(updater.RevocationProtocolID, func(ctx context.Context, stream transport.Stream) error {
			return m.revocations.HandleGossipStream(ctx, stream)
		})
		_ = m.mux.RegisterProtocol(updater.OfficialIndexProtocolID, func(ctx context.Context, stream transport.Stream) error {
			return m.official.HandleGossipStream(ctx, stream)
		})
		if effectiveRole == routing.RoleEdgeRelay && netProf.IsDualStack {
			_ = ipv6.ServeDualStackBridge(context.Background(), m.mux, nil)
		}
		if priv, err := ident.PrivateKey(); err == nil {
			_ = m.mux.RegisterProtocol(transport.ProbeProtocolID, func(ctx context.Context, stream transport.Stream) error {
				return transport.ServeProbeStream(priv, stream)
			})
		}
	}
	m.manager.ConfigureRuntime(ident, m.mux, store, nil)
	m.gateway = gateway.NewGateway(gateway.Config{
		ConsoleHandler: m.consoleMux(),
		StreamMux:      m.mux,
		CASStore:       m.casStore,
		CASSwarm:       m.casSwarm,
	})
	return m, nil
}

func (d *daemon) run(ctx context.Context) error {
	addr := fmt.Sprintf("127.0.0.1:%d", d.cfg.APIPort)
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	srv := &http.Server{Handler: d.routes(), ReadHeaderTimeout: 10 * time.Second}
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	}()
	log.Printf("salpd listening api=%s role=%s ipv6_gua=%v peer=%s", addr, d.cfg.Role, d.netProf.HasGlobalIPv6, d.ident.PeerID)
	d.startSyncLoop(ctx)
	err = srv.Serve(ln)
	if d.mux != nil {
		_ = d.mux.Close()
	}
	return err
}

// startSyncLoop periodically exchanges community plugin indexes and publisher
// revocations with configured peers over the overlay stream mux.
func (d *daemon) startSyncLoop(ctx context.Context) {
	if d.mux == nil || len(d.cfg.SyncPeers) == 0 {
		return
	}
	interval := time.Duration(d.cfg.SyncIntervalSec) * time.Second
	if interval <= 0 {
		interval = 30 * time.Second
	}
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				for _, peer := range d.cfg.SyncPeers {
					_, _ = d.community.SyncWithPeer(ctx, d.mux, peer)
					applied, err := d.official.SyncWithPeer(ctx, d.mux, peer)
					if err == nil && applied {
						_ = d.manager.PurgeRevoked(ctx)
					}
					if _, err := d.revocations.SyncWithPeer(ctx, d.mux, peer); err == nil {
						_ = d.manager.PurgeRevoked(ctx)
					}
				}
			}
		}
	}()
}

func (d *daemon) routes() http.Handler {
	if d.gateway != nil {
		return d.gateway
	}
	return d.consoleMux()
}

func (d *daemon) consoleMux() http.Handler {
	mux := http.NewServeMux()
	if d.shell != nil {
		mux.HandleFunc("/", d.shell.ServeConsole)
		mux.HandleFunc("/api/mounted-plugins", d.shell.ServeMountedPlugins)
		mux.Handle("/p", d.shell)
		mux.Handle("/p/", d.shell)
	}
	mux.HandleFunc("/api/status", d.handleStatus)
	mux.HandleFunc("/api/netgrade", d.handleNetGrade)
	mux.HandleFunc("/api/traffic", d.handleTraffic)
	mux.HandleFunc("/api/fallback/recover", d.handleFallbackRecover)
	mux.HandleFunc("/api/plugins", d.handlePlugins)
	mux.HandleFunc("/api/plugins/install", d.handlePluginInstall)
	mux.HandleFunc("/api/plugins/grant", d.handlePluginGrant)
	mux.HandleFunc("/api/plugins/action", d.handlePluginAction)
	mux.HandleFunc("/api/join", d.handleJoin)
	mux.HandleFunc("/api/community-index", d.handleCommunityIndex)
	mux.HandleFunc("/api/community-index/merge", d.handleCommunityMerge)
	mux.HandleFunc("/api/chunks/", d.handleChunk)
	mux.HandleFunc("/api/community/install", d.handleCommunityInstall)
	mux.HandleFunc("/api/official-index", d.handleOfficialIndex)
	mux.HandleFunc("/api/official-index/apply", d.handleOfficialIndexApply)
	mux.HandleFunc("/api/plugin-revocations", d.handlePluginRevocations)
	mux.HandleFunc("/api/official-plugin/stage", d.handleOfficialPluginStage)
	mux.HandleFunc("/api/official-plugin/activate", d.handleOfficialPluginActivate)
	mux.HandleFunc("/api/official-plugin/rollback", d.handleOfficialPluginRollback)
	return mux
}

func (d *daemon) handleStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	listenAddr := ""
	if d.mux != nil {
		listenAddr = d.mux.ListenAddr()
	}
	writeJSON(w, map[string]any{
		"role":            d.cfg.Role,
		"peer_id":         d.ident.PeerID,
		"network":         d.cfg.NetworkName,
		"listen_addr":     listenAddr,
		"api_port":        d.cfg.APIPort,
		"has_global_ipv6": d.netProf.HasGlobalIPv6,
		"is_dual_stack":   d.netProf.IsDualStack,
		"plugins":         len(d.manager.List()),
		"mailbox":         d.mailbox.Len(),
		"uptime_secs":     int(time.Since(d.started).Seconds()),
		"go_version":      "go",
		"data_dir":        d.cfg.DataDir,
	})
}

func (d *daemon) handleNetGrade(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	prof, autoRole, err := transport.EvaluateNodeGrade(r.Context(), d.cfg.Peers)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	d.mu.Lock()
	d.netProf = prof
	d.mu.Unlock()
	writeJSON(w, map[string]any{
		"active_role":       d.router.Role().Role,
		"recommended_role":  autoRole,
		"connectivity":      prof,
		"dual_stack_bridge": d.router.Role().Role == routing.RoleEdgeRelay && prof.IsDualStack,
	})
}

func (d *daemon) handleTraffic(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, map[string]any{
			"role":        d.router.Role(),
			"shaper":      d.shaper.Snapshot(),
			"cas_offload": d.casSwarm.Stats(),
		})
	case http.MethodPost:
		var req struct {
			MaxRelayRatio float64 `json:"max_relay_ratio"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}
		d.shaper.SetMaxRelayRatio(req.MaxRelayRatio)
		writeJSON(w, map[string]any{"ok": true, "shaper": d.shaper.Snapshot()})
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (d *daemon) handleFallbackRecover(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Force         bool     `json:"force"`
		P2PHealthy    bool     `json:"p2p_healthy"`
		LocalSequence uint64   `json:"local_sequence"`
		Mirrors       []string `json:"mirrors,omitempty"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 64*1024)).Decode(&req)
	client := *d.fallback
	if len(req.Mirrors) > 0 {
		client.Mirrors = req.Mirrors
	}
	localSeq := req.LocalSequence
	if localSeq == 0 {
		localSeq = d.cfg.CoreSequence
	}
	res, err := client.CheckAndRecover(r.Context(), req.P2PHealthy, req.Force, localSeq)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	if len(res.BootstrapPeers) > 0 {
		d.mu.Lock()
		d.cfg.Peers = res.BootstrapPeers
		d.mu.Unlock()
	}
	writeJSON(w, res)
}

func (d *daemon) handlePlugins(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	writeJSON(w, map[string]any{"plugins": d.manager.List()})
}

func (d *daemon) handlePluginInstall(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Path string `json:"path"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Path == "" {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	rec, err := d.manager.InstallPlugin(r.Context(), req.Path, nil)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	writeJSON(w, rec)
}

func (d *daemon) handlePluginGrant(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		ID           string          `json:"id"`
		Capabilities []pb.Capability `json:"capabilities"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.ID == "" {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	caps := make([]*pb.Capability, 0, len(req.Capabilities))
	for i := range req.Capabilities {
		caps = append(caps, &pb.Capability{Type: req.Capabilities[i].GetType(), Scope: req.Capabilities[i].GetScope()})
	}
	if err := d.manager.Guard().Grant(req.ID, caps); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	writeJSON(w, map[string]any{"ok": true})
}

func (d *daemon) handlePluginAction(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		ID     string `json:"id"`
		Action string `json:"action"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.ID == "" {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	var err error
	switch req.Action {
	case "enable":
		err = d.manager.EnablePlugin(req.ID, true)
	case "disable":
		err = d.manager.EnablePlugin(req.ID, false)
	case "start":
		err = d.manager.StartPlugin(r.Context(), req.ID)
	case "stop":
		err = d.manager.StopPlugin(r.Context(), req.ID)
	case "remove":
		err = d.manager.RemovePlugin(r.Context(), req.ID)
	default:
		http.Error(w, "unknown action", http.StatusBadRequest)
		return
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	writeJSON(w, map[string]any{"ok": true})
}

func (d *daemon) handleJoin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Invite string `json:"invite"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	tok, err := identity.ParseInviteCode(req.Invite)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	writeJSON(w, map[string]any{"ok": true, "invite_id": tok.InviteID, "network_id": tok.NetworkID, "bootstrap_peers": tok.BootstrapPeers})
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func (d *daemon) handleCommunityIndex(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte("["))
	for i, e := range d.community.List() {
		if i > 0 {
			_, _ = w.Write([]byte(","))
		}
		raw, err := protojson.Marshal(e)
		if err != nil {
			continue
		}
		_, _ = w.Write(raw)
	}
	_, _ = w.Write([]byte("]\n"))
}

func (d *daemon) handleCommunityMerge(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	entry := &pb.CommunityIndexEntry{}
	if err := protojson.Unmarshal(raw, entry); err != nil {
		http.Error(w, "invalid community entry: "+err.Error(), http.StatusBadRequest)
		return
	}
	if err := d.community.Add(entry, time.Now()); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	writeJSON(w, map[string]any{
		"ok": true, "plugin_id": entry.GetManifest().GetPluginId(), "version": entry.GetManifest().GetVersion(),
	})
}

func (d *daemon) handleChunk(w http.ResponseWriter, r *http.Request) {
	hash := strings.TrimPrefix(r.URL.Path, "/api/chunks/")
	hash = strings.ToLower(strings.TrimSpace(hash))
	if !updater.ValidChunkHash(hash) {
		http.Error(w, "invalid chunk hash", http.StatusBadRequest)
		return
	}
	switch r.Method {
	case http.MethodGet:
		chunk, err := d.chunks.Get(hash)
		if err != nil {
			http.Error(w, err.Error(), http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(chunk)
	case http.MethodPut, http.MethodPost:
		raw, err := io.ReadAll(io.LimitReader(r.Body, d.chunks.MaxChunkSize()+1))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if int64(len(raw)) > d.chunks.MaxChunkSize() {
			http.Error(w, "chunk too large", http.StatusRequestEntityTooLarge)
			return
		}
		got, err := d.chunks.Put(raw)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if got != hash {
			_ = os.Remove(filepath.Join(d.cfg.DataDir, "chunks", got+".chunk"))
			http.Error(w, "chunk hash mismatch", http.StatusBadRequest)
			return
		}
		writeJSON(w, map[string]any{"ok": true, "hash": got})
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (d *daemon) handleCommunityInstall(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		PluginID     string          `json:"plugin_id"`
		Version      string          `json:"version"`
		Capabilities []pb.Capability `json:"capabilities"`
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := json.Unmarshal(raw, &req); err != nil || req.PluginID == "" || req.Version == "" {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	var entry *pb.CommunityIndexEntry
	for _, e := range d.community.List() {
		if e.GetManifest().GetPluginId() == req.PluginID && e.GetManifest().GetVersion() == req.Version {
			entry = e
			break
		}
	}
	if entry == nil {
		http.Error(w, "plugin not found in community index", http.StatusNotFound)
		return
	}
	artifact, err := d.chunks.Assemble(entry.GetChunkHashes())
	if err != nil {
		http.Error(w, "artifact chunks unavailable: "+err.Error(), http.StatusConflict)
		return
	}
	manifest := entry.GetManifest()
	sum := sha256.Sum256(artifact)
	if manifest.GetArtifactSize() != 0 && uint64(len(artifact)) != manifest.GetArtifactSize() {
		http.Error(w, "artifact size mismatch", http.StatusBadRequest)
		return
	}
	if hex.EncodeToString(sum[:]) != strings.ToLower(manifest.GetArtifactSha256()) {
		http.Error(w, "artifact hash mismatch", http.StatusBadRequest)
		return
	}
	tmpDir, err := os.MkdirTemp(d.cfg.DataDir, ".install-*")
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	defer os.RemoveAll(tmpDir)
	manifestRaw, err := protojson.Marshal(manifest)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if err := os.WriteFile(filepath.Join(tmpDir, "manifest.json"), manifestRaw, 0o600); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if err := os.WriteFile(filepath.Join(tmpDir, "plugin.wasm"), artifact, 0o600); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	rec, err := d.manager.InstallPlugin(r.Context(), tmpDir, req.Capabilities)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := d.manager.StartPlugin(r.Context(), req.PluginID); err != nil {
		http.Error(w, "installed but start failed: "+err.Error(), http.StatusBadRequest)
		return
	}
	writeJSON(w, rec)
}

func (d *daemon) handleOfficialIndex(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	cur := d.official.Current()
	if cur == nil {
		writeJSON(w, map[string]any{"index": nil})
		return
	}
	raw, err := protojson.Marshal(cur)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(raw)
}

func (d *daemon) handleOfficialIndexApply(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, 8<<20))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	entry := &pb.OfficialIndexEntry{}
	if err := protojson.Unmarshal(raw, entry); err != nil {
		http.Error(w, "invalid official index: "+err.Error(), http.StatusBadRequest)
		return
	}
	if err := d.official.Apply(entry, time.Now()); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := d.manager.PurgeRevoked(r.Context()); err != nil {
		http.Error(w, "index applied but purge failed: "+err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]any{
		"ok": true, "sequence": entry.GetSequence(),
		"revoked_hashes": len(entry.GetRevokedPluginHashes()),
	})
}

func (d *daemon) handlePluginRevocations(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, map[string]any{"revocations": d.revocations.List()})
	case http.MethodPost:
		raw, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		rec := &updater.PublisherRevocation{}
		if err := json.Unmarshal(raw, rec); err != nil {
			http.Error(w, "invalid revocation record", http.StatusBadRequest)
			return
		}
		if err := d.revocations.Add(rec, time.Now()); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if err := d.manager.PurgeRevoked(r.Context()); err != nil {
			http.Error(w, "revocation recorded but purge failed: "+err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, map[string]any{"ok": true, "artifact_sha256": rec.ArtifactSHA256})
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (d *daemon) handleOfficialPluginStage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		PluginID       string          `json:"plugin_id"`
		ArtifactBase64 string          `json:"artifact_base64"`
		Manifest       json.RawMessage `json:"manifest"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<20)).Decode(&req); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	artifact, err := base64.StdEncoding.DecodeString(req.ArtifactBase64)
	if err != nil || len(artifact) == 0 {
		http.Error(w, "invalid artifact base64", http.StatusBadRequest)
		return
	}
	manifest, err := pluginhost.UnmarshalManifestJSON(req.Manifest)
	if err != nil {
		http.Error(w, "invalid manifest: "+err.Error(), http.StatusBadRequest)
		return
	}
	if req.PluginID != "" && manifest.GetPluginId() != req.PluginID {
		http.Error(w, "plugin id mismatch", http.StatusBadRequest)
		return
	}
	tmp, err := os.CreateTemp(d.cfg.DataDir, ".stage-*")
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	tmpName := tmp.Name()
	_, _ = tmp.Write(artifact)
	_ = tmp.Close()
	defer os.Remove(tmpName)
	tier, err := pluginhost.VerifyPluginPackage(manifest, tmpName, d.trust)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if tier != pb.TrustTier_TRUST_TIER_OFFICIAL {
		http.Error(w, "official plugin signature threshold not met", http.StatusBadRequest)
		return
	}
	for _, protoID := range manifest.GetProtocolIds() {
		if err := pluginhost.EnforceNamespace(pb.TrustTier_TRUST_TIER_OFFICIAL, manifest.GetPublisherPubkey(), protoID); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
	}
	slot, err := d.slots.StageOfficial(manifest.GetPluginId(), manifest.GetVersion(), artifact, req.Manifest)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	writeJSON(w, map[string]any{"ok": true, "slot": slot, "plugin_id": manifest.GetPluginId(), "version": manifest.GetVersion()})
}

func (d *daemon) handleOfficialPluginActivate(w http.ResponseWriter, r *http.Request) {
	d.officialSlotAction(w, r, false)
}

func (d *daemon) handleOfficialPluginRollback(w http.ResponseWriter, r *http.Request) {
	d.officialSlotAction(w, r, true)
}

func (d *daemon) officialSlotAction(w http.ResponseWriter, r *http.Request, rollback bool) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		PluginID string `json:"plugin_id"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil || req.PluginID == "" {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	var err error
	if rollback {
		err = d.slots.Rollback(req.PluginID)
	} else {
		err = d.slots.Activate(req.PluginID)
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	rec, err := d.installActiveOfficialSlot(r.Context(), req.PluginID)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	slotInfo, slotName, _, _ := d.slots.Active(req.PluginID)
	writeJSON(w, map[string]any{"ok": true, "slot": slotName, "version": slotInfo.Version, "plugin": rec})
}

func (d *daemon) installActiveOfficialSlot(ctx context.Context, pluginID string) (*pb.PluginRecord, error) {
	slotInfo, _, artifact, err := d.slots.Active(pluginID)
	if err != nil {
		return nil, err
	}
	if len(slotInfo.Manifest) == 0 {
		return nil, fmt.Errorf("slot for %q has no manifest", pluginID)
	}
	manifest, err := pluginhost.UnmarshalManifestJSON(slotInfo.Manifest)
	if err != nil {
		return nil, err
	}
	tmpDir, err := os.MkdirTemp(d.cfg.DataDir, ".official-install-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmpDir)
	if err := os.WriteFile(filepath.Join(tmpDir, "manifest.json"), slotInfo.Manifest, 0o600); err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(tmpDir, "plugin.wasm"), artifact, 0o600); err != nil {
		return nil, err
	}
	caps := make([]pb.Capability, 0, len(manifest.GetCapabilities()))
	for _, c := range manifest.GetCapabilities() {
		caps = append(caps, pb.Capability{Type: c.GetType(), Scope: c.GetScope()})
	}
	if _, ok := d.manager.Get(pluginID); ok {
		_ = d.manager.StopPlugin(ctx, pluginID)
	}
	rec, err := d.manager.InstallPlugin(ctx, tmpDir, caps)
	if err != nil {
		return nil, err
	}
	if err := d.manager.StartPlugin(ctx, pluginID); err != nil {
		return nil, err
	}
	return rec, nil
}
