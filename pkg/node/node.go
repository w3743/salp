package node

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math/rand/v2"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	"github.com/w3743/salp/pkg/cas"
	"github.com/w3743/salp/pkg/gateway"
	"github.com/w3743/salp/pkg/identity"
	"github.com/w3743/salp/pkg/mailbox"
	"github.com/w3743/salp/pkg/netauth"
	"github.com/w3743/salp/pkg/pluginhost"
	"github.com/w3743/salp/pkg/pluginhost/pb"
	"github.com/w3743/salp/pkg/routing"
	"github.com/w3743/salp/pkg/sealer"
	"github.com/w3743/salp/pkg/transport"
	"github.com/w3743/salp/pkg/transport/easytier"
	"github.com/w3743/salp/pkg/transport/ipv6"
	"github.com/w3743/salp/pkg/updater"
	"github.com/w3743/salp/plugins/drive"
	"github.com/w3743/salp/plugins/ledger"
	"github.com/w3743/salp/plugins/tunnel"
	"github.com/w3743/salp/plugins/voice"
)

// DefaultFallbackMirrors lists multi-provider free public static hosting endpoints
// (Cloudflare Pages, GitHub Pages, GitLab Pages) for signed release metadata.
var DefaultFallbackMirrors = []string{
	"https://salp-fallback.pages.dev/official-fallback-v2.json",
	"https://salp-fallback.pages.dev/official-fallback.json",
	"https://w3743.github.io/salp/official-fallback-v2.json",
	"https://w3743.github.io/salp/official-fallback.json",
	"https://w3743.gitlab.io/salp/official-fallback-v2.json",
	"https://w3743.gitlab.io/salp/official-fallback.json",
}

// Config is the salpd JSON configuration file format.
type Config struct {
	SharedFabricIPv4      string   `json:"shared_fabric_ipv4,omitempty"`
	SharedFabricListen    bool     `json:"shared_fabric_listen,omitempty"`
	AutoPublicFabric      bool     `json:"auto_public_fabric,omitempty"`
	SealerRequireHardware bool     `json:"sealer_require_hardware,omitempty"`
	SealerPassphraseFile  string   `json:"sealer_passphrase_file,omitempty"`
	DesktopStartupArgs    []string `json:"-"`
	OfflineContactsFile   string   `json:"offline_contacts_file,omitempty"`
	OfflineMailboxPeers   []string `json:"offline_mailbox_peers,omitempty"`
	ServeOfflineMailbox   bool     `json:"serve_offline_mailbox,omitempty"`
	Mode                  string   `json:"mode,omitempty"`
	Listen                string   `json:"listen,omitempty"`
	Role                  string   `json:"role"` // "auto" | "leaf" | "edge_relay" | "core_seed" | "relay"
	NetworkName           string   `json:"network_name"`
	NetworkSecret         string   `json:"network_secret"`
	Peers                 []string `json:"peers"`
	// OverlayPort is the overlay stream mux listen port on the shared fabric.
	// Note that 8810 is also PublicGroupGossipPort (public-group gossip
	// listens on the same port): an overlay_port of 8810 collides with it —
	// acceptance-round test instances moved to 8812/8813 to avoid the clash.
	OverlayPort       uint16   `json:"overlay_port"`
	APIPort           int      `json:"api_port"`
	DataDir           string   `json:"data_dir"`
	RootPublicKeys    []string `json:"root_public_keys"`
	AdmissionCertFile string   `json:"admission_cert_file,omitempty"`
	AllowEdgeRelay    bool     `json:"allow_edge_relay,omitempty"`
	// AllowCRLReset confirms a private CRL reset when the sealed sequence
	// (SALP-L6) no longer matches the durable file.
	AllowCRLReset bool `json:"allow_crl_reset,omitempty"`
	// AllowAccountRevocationReset confirms an account revocation baseline
	// reset when the sealed per-PeerID sequences (SALP §4 W3) no longer
	// match the durable revocation file. Mirrors AllowCRLReset semantics.
	AllowAccountRevocationReset bool     `json:"allow_account_revocation_reset,omitempty"`
	AllowLAN                    bool     `json:"allow_lan"`
	MaxRelayRatio               float64  `json:"max_relay_ratio"`
	UpdateRootPublicKeys        []string `json:"update_root_public_keys,omitempty"`
	DisableStartupUpdate        bool     `json:"disable_startup_update,omitempty"`
	AutoApplyUpdate             bool     `json:"auto_apply_update,omitempty"`
	DisableAutoApplyUpdate      bool     `json:"disable_auto_apply_update,omitempty"`
	RunningVersion              string   `json:"-"`
	CoreSequence                uint64   `json:"core_sequence"`
	FallbackMirrors             []string `json:"fallback_mirrors"`
	// SyncPeers lists overlay peers for periodic community index and
	// revocation sync. Targets are dial addresses for Mux.OpenStream: a
	// bare 32-hex peer-id is not dialable, so use the peer-id@overlay-addr:port
	// form (e.g. 99ae9d50…@100.64.71.3:8812), which also pins the expected
	// remote identity.
	SyncPeers       []string `json:"sync_peers,omitempty"`
	SyncIntervalSec int      `json:"sync_interval_sec,omitempty"`
	// BridgeDestinations opts an edge relay in to exact public IPv6 host:port targets.
	BridgeDestinations []string `json:"bridge_destinations,omitempty"`
	// DriveStorageMaxBytes caps the total size of live drive files (0 = use
	// the built-in default, negative = unlimited). DriveChunkMaxBytes caps the
	// local chunk cache the same way.
	DriveStorageMaxBytes int64 `json:"drive_storage_max_bytes,omitempty"`
	DriveChunkMaxBytes   int64 `json:"drive_chunk_max_bytes,omitempty"`
	// DriveSyncIntervalSec is the background drive file-table sync period in
	// seconds (0 = default 30s, negative = disabled). Manual refresh still works.
	DriveSyncIntervalSec int `json:"drive_sync_interval_sec,omitempty"`
	// Tunnel configures Phase 1 userspace TCP/UDP port forwarding and directed
	// discovery-broadcast relay bound to private network membership.
	Tunnel TunnelConfig `json:"tunnel,omitempty"`
}

type Node struct {
	startupUpdater *updater.FallbackClient
	updateMu       sync.Mutex
	updateStatus   UpdateStatus
	executablePath func() (string, error)
	stopFn         func()
	// apiPort is the HTTP listen port actually resolved by RunListener; it
	// stays zero until a listener binds, so status falls back to cfg.APIPort.
	apiPort int

	fabric              transport.OverlayBackend
	stopFabric          func()
	privateStartFailure string
	fabricIPv4          string
	fabricAuto          bool
	fabricListenPort    uint16
	lanOnboard          *LANOnboardRegistry
	lanOnboardConn      *net.UDPConn
	lanOnboardNotify    chan struct{}
	pairingMgr          *PairingSessionManager
	relaySelector       *RelayFailoverSelector
	privateMu           sync.Mutex
	privateNet          *privateNetwork
	privateMux          *transport.Mux
	privateCRL          *privateCRL
	privateTrust        *identity.TrustStore
	tunnelSvc           *tunnel.Service
	closing             bool

	imWorkspace             http.Handler
	desktopPlugins          map[string]http.Handler
	ensurePublicGroup       func(members ...string)
	publicGroupMembers      func() []string
	onInboundGroupMsg       func(groupID string, epoch uint64, sender, cipher string) (string, error)
	onInboundSignedGroupMsg func(groupID, sender string, version int, epoch uint64, cipher, senderPub string, sentAt int64, senderSig string) (string, error)
	serveGroupStream        func(ctx context.Context, conn net.Conn) error
	publicDialFn            func(ctx context.Context, addr string) (net.Conn, error)
	publicRoster            *publicRoster
	publicGossipLn          net.Listener
	publicGossipKernelLn    net.Listener
	publicLANConn           net.PacketConn
	account                 *accountStore
	offlineAPI              http.HandlerFunc
	pollOffline             func(context.Context) (int, error)
	agentCAS                *cas.Store
	auth                    *agentAuth
	csrf                    string
	cfg                     Config
	sealer                  sealer.Sealer
	ident                   *identity.NodeIdentity
	mux                     *transport.Mux
	manager                 *pluginhost.Manager
	mailbox                 *mailbox.Store
	router                  *routing.Router
	shaper                  *routing.IdleUploadShaper
	netProf                 transport.ConnectivityProfile
	casStore                *cas.Store
	casSwarm                *cas.SwarmFetcher
	gateway                 *gateway.Gateway
	ledger                  *ledger.Service
	voiceRoom               *voice.Service
	driveSvc                *drive.Service
	driveGroupLister        func() []string
	fallback                *updater.FallbackClient
	trust                   *identity.TrustStore
	community               *updater.IndexStore
	official                *updater.OfficialIndexStore
	revocations             *updater.RevocationStore
	chunks                  *updater.ChunkStore
	slots                   *updater.PluginSlotStore
	started                 time.Time
	mu                      sync.RWMutex
}

func LoadConfig(path string) (Config, error) {
	cfg := Config{
		Role:                 "auto",
		OverlayPort:          8800,
		APIPort:              8848,
		MaxRelayRatio:        0.30,
		FallbackMirrors:      append([]string(nil), DefaultFallbackMirrors...),
		DriveStorageMaxBytes: 4 << 30,
		DriveChunkMaxBytes:   256 << 20,
		DriveSyncIntervalSec: 30,
	}
	if path != "" {
		raw, err := os.ReadFile(path)
		if err != nil {
			return cfg, err
		}
		doc := struct {
			*Config
			RemovedIsolationKey string `json:"shared_fabric_isolation_key"`
		}{Config: &cfg}
		if err := json.Unmarshal(raw, &doc); err != nil {
			return cfg, err
		}
		if doc.RemovedIsolationKey != "" {
			return cfg, errors.New("isolated shared fabric was removed; configure a separate profile for the shared transport")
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

func New(cfg Config) (*Node, error) {
	if cfg.Mode == "" {
		cfg.Mode = "serve"
	}
	if cfg.Mode != "serve" && cfg.Mode != "desktop" {
		return nil, errors.New("invalid node mode")
	}
	if cfg.Role != "" && cfg.Role != "auto" {
		if err := routing.NodeRole(cfg.Role).Validate(); err != nil {
			return nil, err
		}
	}
	if cfg.Listen != "" && !loopbackListen(cfg.Listen) {
		return nil, errors.New("listen address must be numeric loopback")
	}
	if err := cfg.Tunnel.Validate(); err != nil {
		return nil, err
	}

	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return nil, err
	}
	auth, err := openAgentAuth(cfg.DataDir)
	if err != nil {
		return nil, err
	}
	csrf, err := randomSecret()
	if err != nil {
		return nil, err
	}
	seal, err := nodeSealer(cfg)
	if err != nil {
		return nil, err
	}
	ident, err := identity.LoadOrInitIdentity(seal, filepath.Join(cfg.DataDir, "identity"))
	if err != nil {
		return nil, err
	}
	cfg, err = loadFabricSettings(context.Background(), cfg, seal)
	if err != nil {
		return nil, fmt.Errorf("load shared fabric settings: %w", err)
	}
	fabricAuto := false
	if cfg.AutoPublicFabric && cfg.SharedFabricIPv4 == "" && !cfg.SharedFabricListen && cfg.NetworkName == "" {
		cfg.SharedFabricIPv4 = defaultFabricIPv4(ident.PeerID)
		cfg.Peers = publicRelays()
		fabricAuto = true
	}
	var fabricCfg transport.GlobalMeshConfig
	if cfg.SharedFabricIPv4 != "" || cfg.SharedFabricListen {
		var err error
		fabricCfg, err = cfg.sharedFabricConfig()
		if err != nil {
			return nil, err
		}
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
	// SALP-L29 point 2: the community index supplies the original publisher
	// for revocation records that do not declare it.
	revocationStore.SetOriginalPublisherLookup(communityStore.PublisherOf)
	slotStore, err := updater.OpenPluginSlotStore(filepath.Join(cfg.DataDir, "slots"))
	if err != nil {
		return nil, err
	}
	casStore, err := cas.OpenStore(filepath.Join(cfg.DataDir, "cas"), cas.DefaultBlockSize)
	if err != nil {
		return nil, err
	}
	casSwarm := cas.NewSwarmFetcher(casStore, nil, 8)
	agentCAS, err := cas.OpenStore(filepath.Join(cfg.DataDir, "agent", "cas"), cas.DefaultBlockSize)
	if err != nil {
		return nil, err
	}

	netProf, autoRole, _ := transport.EvaluateNodeGradeWithOptions(context.Background(), transport.GradeOptions{Seeds: cfg.Peers, AllowEdgeRelay: cfg.AllowEdgeRelay, OnACPower: transport.PlatformOnACPower()})
	effectiveRole := routing.NodeRole(cfg.Role)
	if cfg.Role == "" || cfg.Role == "auto" {
		effectiveRole = autoRole
		cfg.Role = string(effectiveRole)
	}
	rtr := routing.NewRouter(effectiveRole)
	shaper := routing.NewIdleUploadShaper(netProf.MeasuredUpBps, cfg.MaxRelayRatio)
	rtr.RegisterQuotaHook(shaper)
	bundle := buildBuiltinBundle(ident, store, rtr)
	if err := bundle.configureStores(cfg.DataDir); err != nil {
		return nil, fmt.Errorf("configure builtin plugin stores: %w", err)
	}
	if bundle.Drive != nil {
		bundle.Drive.SetStorageQuota(cfg.DriveStorageMaxBytes)
		bundle.Drive.SetChunkQuota(cfg.DriveChunkMaxBytes)
		bundle.Drive.SetRelays(driveRelaysFromPeers(cfg.Peers))
	}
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

	m := &Node{
		desktopPlugins: bundle.API,
		startupUpdater: configureStartupUpdater(cfg, mirrors, chunkStore),
		executablePath: os.Executable,
		account:        openAccountStore(context.Background(), cfg.DataDir, seal, ident, cfg.AllowAccountRevocationReset),
		agentCAS:       agentCAS,
		auth:           auth, csrf: csrf,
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
		ledger:      bundle.Ledger,
		voiceRoom:   bundle.Voice,
		driveSvc:    bundle.Drive,
		fallback:    fbClient,
		trust:       trust,
		community:   communityStore,
		official:    officialStore,
		revocations: revocationStore,
		chunks:      chunkStore,
		slots:       slotStore,
		started:     time.Now(),
	}
	if bundle.IM != nil && ident != nil {
		imSvc := bundle.IM
		selfPeerID := ident.PeerID
		m.driveGroupLister = func() []string { return imSvc.GroupIDsForPeer(selfPeerID) }
	}
	if m.startupUpdater != nil {
		m.startupUpdater.PeerSources = m.peerUpdateSources
	}
	if cfg.NetworkName != "" {
		if cfg.AdmissionCertFile == "" {
			return nil, errors.New("overlay requires admission_cert_file and root_public_keys")
		}
		admission, err := os.ReadFile(cfg.AdmissionCertFile)
		if err != nil {
			return nil, fmt.Errorf("load overlay admission: %w", err)
		}
		priv, err := ident.PrivateKey()
		if err != nil {
			return nil, err
		}
		cert, verify, err := identity.AdmissionTLS(priv, admission, trust, cfg.NetworkName)
		if err != nil {
			return nil, fmt.Errorf("verify local overlay admission: %w", err)
		}
		hostname, err := randomSecret()
		if err != nil {
			return nil, err
		}
		adapter := easytier.NewAdapter()
		m.mux = transport.NewStreamMux(adapter, cfg.OverlayPort, cert, verify)
		if err := m.mux.Start(context.Background(), transport.GlobalMeshConfig{
			NetworkName:   cfg.NetworkName,
			NetworkSecret: cfg.NetworkSecret,
			Peers:         cfg.Peers,
			IPv4:          "",
			Hostname:      hostname[:16],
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
		_ = m.mux.RegisterProtocol(updater.PeerUpdateProtocolID, func(_ context.Context, stream transport.Stream) error {
			return m.servePeerUpdateStream(stream)
		})
		_ = m.mux.RegisterProtocol(driveStreamProtocolID, func(ctx context.Context, stream transport.Stream) error {
			if m.driveSvc == nil {
				_ = stream.Close()
				return nil
			}
			return m.driveSvc.Serve(ctx, stream)
		})
		_ = m.mux.RegisterProtocol(groupStreamProtocolID, func(ctx context.Context, stream transport.Stream) error {
			return m.handleGroupStream(ctx, stream)
		})
		if effectiveRole == routing.RoleEdgeRelay && netProf.IsDualStack && len(cfg.BridgeDestinations) > 0 {
			if err := ipv6.ServeDualStackBridge(context.Background(), m.mux, nil, cfg.BridgeDestinations...); err != nil {
				_ = m.mux.Close()
				return nil, err
			}
		}
		if priv, err := ident.PrivateKey(); err == nil {
			_ = m.mux.RegisterProtocol(transport.ProbeProtocolID, func(ctx context.Context, stream transport.Stream) error {
				return transport.ServeProbeStream(priv, stream, false)
			})
		}
		if tsvc, err := m.buildOverlayTunnelService(m.mux, cfg.NetworkName, trust); err != nil {
			_ = m.mux.Close()
			return nil, err
		} else if tsvc != nil {
			m.tunnelSvc = tsvc
		}
	}
	if fabricCfg.NetworkName != "" {
		m.fabricIPv4 = cfg.SharedFabricIPv4
		m.fabricAuto = fabricAuto
		if err := m.bootSharedFabric(fabricCfg); err != nil {
			if !fabricAuto {
				_ = m.Close(context.Background())
				return nil, fmt.Errorf("start shared fabric: %w", err)
			}
			m.fabricIPv4 = ""
			m.fabricAuto = false
		} else if cfg.SharedFabricListen {
			m.fabricListenPort = DefaultAutoListenPorts[0]
		}
	}
	// Restore persisted autolisten BEFORE the private network so the private
	// mux binds the listener-bearing fabric instance instead of the replaced
	// auto one (round 52: privateMux kept pointing at the stopped auto
	// instance, killing the 8800 mux listener and every overlay probe).
	m.restoreAutoListenIfPersisted(context.Background())
	if err := m.restorePrivateNetwork(); err != nil {
		_ = m.Close(context.Background())
		return nil, fmt.Errorf("restore private network: %w", err)
	}
	var active transport.StreamMux
	if mux := m.activeMux(); mux != nil {
		active = mux
	}
	if err := m.configureOffline(bundle, effectiveRole); err != nil {
		_ = m.Close(context.Background())
		return nil, err
	}
	if err := m.manager.ConfigureRuntime(ident, active, store, nil); err != nil {
		_ = m.Close(context.Background())
		return nil, err
	}
	for _, p := range bundle.Plugins {
		if err := m.manager.RegisterBuiltin(p); err != nil {
			_ = m.Close(context.Background())
			return nil, err
		}
	}
	m.gateway = gateway.NewGateway(gateway.Config{
		ConsoleHandler: m.consoleMux(),
		StreamMux:      active,
		CASStore:       m.casStore,
		CASSwarm:       m.casSwarm,
	})
	m.initUpdateStatus()
	return m, nil
}

// activeMux returns the mux currently carrying node traffic. A restored or
// joined private network takes precedence over a manually configured overlay
// mux. Callers must not hold privateMu.
// driveRelaysFromPeers turns configured overlay peers ("peerID@host:port" or
// plain addresses) into the relay labels used by the drive replica plan.
func driveRelaysFromPeers(peers []string) []string {
	out := make([]string, 0, len(peers))
	seen := make(map[string]bool, len(peers))
	for _, p := range peers {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if id, _, ok := strings.Cut(p, "@"); ok && id != "" {
			p = id
		}
		if seen[p] {
			continue
		}
		seen[p] = true
		out = append(out, p)
	}
	return out
}

func (d *Node) activeMux() *transport.Mux {
	d.privateMu.Lock()
	defer d.privateMu.Unlock()
	return d.activeMuxLocked()
}

// activeMuxLocked is activeMux for callers already holding privateMu.
func (d *Node) activeMuxLocked() *transport.Mux {
	if d.privateMux != nil {
		return d.privateMux
	}
	return d.mux
}

func (d *Node) Run(ctx context.Context) error {
	addr := d.cfg.Listen
	if addr == "" {
		addr = fmt.Sprintf("127.0.0.1:%d", d.cfg.APIPort)
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		_ = d.Close(context.Background())
		return err
	}
	return d.RunListener(ctx, ln, nil)
}

// RunListener serves on an already-bound listener, so selecting a desktop
// fallback port never leaves an unbound gap.
func (d *Node) RunListener(ctx context.Context, ln net.Listener, wrap func(http.Handler) http.Handler) error {
	d.restoreAutoListenIfPersisted(ctx)
	defer d.Close(context.Background())
	defer ln.Close()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	d.updateMu.Lock()
	d.stopFn = cancel
	d.updateMu.Unlock()
	defer func() {
		d.updateMu.Lock()
		d.stopFn = nil
		d.updateMu.Unlock()
	}()
	// Record the resolved listen port so /api/status reports the port this
	// process actually serves (cfg.APIPort is only the configured default).
	d.mu.Lock()
	d.apiPort = 0
	if _, portStr, aerr := net.SplitHostPort(ln.Addr().String()); aerr == nil {
		if p, cerr := strconv.Atoi(portStr); cerr == nil {
			d.apiPort = p
		}
	}
	d.mu.Unlock()
	handler := d.Handler()
	if wrap != nil {
		handler = wrap(handler)
	}
	srv := &http.Server{Handler: handler, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 30 * time.Second}
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	}()
	log.Printf("salp listening api=%s role=%s ipv6_gua=%v", ln.Addr().String(), d.cfg.Role, d.netProf.HasGlobalIPv6)
	d.startSyncLoop(ctx)
	d.startPublicGroupGossipLoop(ctx)
	d.startLANOnboardLoop(ctx)
	d.startOfflineLoop(ctx)
	d.cleanupPreviousExecutableBackup()
	d.startUpdateCheck(ctx)
	err := srv.Serve(ln)
	if err == nil || errors.Is(err, http.ErrServerClosed) {
		d.applyPendingUpdateOnExit()
		return nil
	}
	return err
}

// Close releases transports and the plugin runtime.
func (d *Node) Close(ctx context.Context) error {
	d.privateMu.Lock()
	d.closing = true
	privateMux := d.privateMux
	crl := d.privateCRL
	tunnelSvc := d.tunnelSvc
	d.privateCRL = nil
	d.privateMux = nil
	d.privateTrust = nil
	d.tunnelSvc = nil
	stopFabric := d.stopFabric
	d.stopFabric = nil
	publicGossipLn := d.publicGossipLn
	d.publicGossipLn = nil
	publicGossipKernelLn := d.publicGossipKernelLn
	d.publicGossipKernelLn = nil
	publicLANConn := d.publicLANConn
	d.publicLANConn = nil
	lanOnboardConn := d.lanOnboardConn
	d.lanOnboardConn = nil
	d.lanOnboardNotify = nil
	d.privateMu.Unlock()
	// Stop the background drive file-table sync before the stream mux goes
	// away so the loop never dials through a torn-down transport.
	if d.driveSvc != nil {
		d.driveSvc.StopPeriodicSync()
	}
	if publicGossipLn != nil {
		_ = publicGossipLn.Close()
	}
	if publicGossipKernelLn != nil {
		_ = publicGossipKernelLn.Close()
	}
	if publicLANConn != nil {
		_ = publicLANConn.Close()
	}
	if lanOnboardConn != nil {
		_ = lanOnboardConn.Close()
	}
	crl.stopSync()
	if tunnelSvc != nil {
		_ = tunnelSvc.Close()
	}
	if privateMux != nil {
		_ = privateMux.Close()
	}
	if d.mux != nil {
		_ = d.mux.Close()
	}
	if stopFabric != nil {
		stopFabric()
	}
	return d.manager.WASM().Close(ctx)
}

// startSyncLoop periodically exchanges community plugin indexes and publisher
// revocations with configured peers over the overlay stream mux.
func (d *Node) startSyncLoop(ctx context.Context) {
	if d.mux == nil || len(d.cfg.SyncPeers) == 0 {
		return
	}
	interval := time.Duration(d.cfg.SyncIntervalSec) * time.Second
	if interval <= 0 {
		interval = 30 * time.Second
	}
	go func() {
		timer := time.NewTimer(jitteredSync(interval))
		defer timer.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-timer.C:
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
				timer.Reset(jitteredSync(interval))
			}
		}
	}()
}

func jitteredSync(interval time.Duration) time.Duration {
	spread := interval / 10 * 3
	if spread <= 0 {
		return interval
	}
	return interval - spread + rand.N(2*spread+1)
}

// Handler exposes the shared HTTP gateway and local API.
func (d *Node) Handler() http.Handler { return d.secure(d.routes()) }
func (d *Node) routes() http.Handler {
	if d.gateway != nil {
		return d.gateway
	}
	return d.consoleMux()
}

func (d *Node) consoleMux() http.Handler {
	mux := http.NewServeMux()
	if d.imWorkspace != nil {
		mux.Handle("/api/desktop/im/", http.StripPrefix("/api/desktop/im", d.imWorkspace))
	}
	for name, handler := range d.desktopPlugins {
		prefix := "/api/desktop/" + name
		mux.Handle(prefix+"/", http.StripPrefix(prefix, handler))
	}
	mux.HandleFunc("/api/status", d.handleStatus)
	mux.HandleFunc("/api/account", d.handleAccountStatus)
	mux.HandleFunc("/api/account/create", d.handleAccountCreate)
	mux.HandleFunc("/api/account/recover", d.handleAccountRecover)
	mux.HandleFunc("/api/account/device/issue", d.handleAccountDeviceIssue)
	mux.HandleFunc("/api/account/device/bind", d.handleAccountDeviceBind)
	mux.HandleFunc("/api/account/device/revoke", d.handleAccountDeviceRevoke)
	mux.HandleFunc("/api/settings", d.handleDesktopSettings)
	mux.HandleFunc("/api/settings/autostart", d.handleDesktopSettings)
	mux.HandleFunc("/api/capabilities", d.handleCapabilities)
	mux.HandleFunc("/api/tokens", d.handleTokens)
	mux.HandleFunc("/api/audit", d.handleAudit)
	if d.offlineAPI != nil {
		mux.HandleFunc("/api/im/offline/", d.offlineAPI)
	}
	mux.HandleFunc("/api/cas/", d.handleAgentCAS)
	mux.HandleFunc("/api/plugins/invoke", d.handleAgentInvoke)
	mux.HandleFunc("/api/netgrade", d.handleNetGrade)
	mux.HandleFunc("/api/traffic", d.handleTraffic)
	mux.HandleFunc("/api/fallback/recover", d.handleFallbackRecover)
	mux.HandleFunc("/api/fallback/check", d.handleFallbackCheck)
	mux.HandleFunc("/api/update", d.handleUpdateStatus)
	mux.HandleFunc("/api/update/check", d.handleUpdateCheck)
	mux.HandleFunc("/api/update/apply", d.handleUpdateApply)
	mux.HandleFunc("/api/update/rollback", d.handleUpdateRollback)
	mux.HandleFunc("/api/update/restart", d.handleUpdateRestart)
	mux.HandleFunc("/api/plugins", d.handlePlugins)
	mux.HandleFunc("/api/plugins/install", d.handlePluginInstall)
	mux.HandleFunc("/api/plugins/grant", d.handlePluginGrant)
	mux.HandleFunc("/api/plugins/action", d.handlePluginAction)
	mux.HandleFunc("/api/join", d.handleJoin)
	mux.HandleFunc("/api/network/device", d.handlePrivateNetwork)
	mux.HandleFunc("/api/network/fabric", d.handlePrivateNetwork)
	mux.HandleFunc("/api/network/autolisten", d.handlePrivateNetwork)
	mux.HandleFunc("/api/network/nearby", d.handleNearbyCandidates)
	mux.HandleFunc("/api/network/path", d.handleNetworkPath)
	mux.HandleFunc("/api/network/cert", d.handleNetworkCertStatus)
	mux.HandleFunc("/api/network/renew", d.handleNetworkRenew)
	mux.HandleFunc("/api/pairing/sessions", d.handlePairingSessions)
	mux.HandleFunc("/api/pairing/approve", d.handlePairingDecision)
	mux.HandleFunc("/api/pairing/reject", d.handlePairingDecision)
	mux.HandleFunc("/api/pairing/cancel", d.handlePairingDecision)
	mux.HandleFunc("/api/network/create", d.handlePrivateNetwork)
	mux.HandleFunc("/api/invite/create", d.handlePrivateNetwork)
	mux.HandleFunc("/api/network/probe", d.handlePrivateProbe)
	mux.HandleFunc("/api/network/revoke", d.handlePrivateRevoke)
	mux.HandleFunc("/api/tunnel/status", d.handleTunnelStatus)
	mux.HandleFunc("/api/tunnel/targets", d.handleTunnelTargets)
	mux.HandleFunc("/api/tunnel/dial-echo", d.handleTunnelDialEcho)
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

func (d *Node) handleStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	d.privateMu.Lock()
	name, owner, joined, private := d.cfg.NetworkName, false, d.mux != nil, false
	listenAddr := ""
	if d.privateNet != nil {
		name, joined, private = d.privateNet.Name, true, true
		owner = len(d.privateNet.Issuer) != 0
		if d.privateMux != nil {
			listenAddr = d.privateMux.ListenAddr()
		}
	}
	startFailure := d.privateStartFailure
	fabricReady := d.fabric != nil
	fabricIPv4 := d.fabricIPv4
	fabricListenPort := d.fabricListenPort
	var pubMembers []string
	var pubPeers []publicPeerSnapshot
	if fabricReady {
		seen := make(map[string]bool)
		addMember := func(id string) {
			id = strings.TrimSpace(id)
			if id != "" && !seen[id] {
				seen[id] = true
				pubMembers = append(pubMembers, id)
			}
		}
		if d.publicGroupMembers != nil {
			for _, id := range d.publicGroupMembers() {
				addMember(id)
			}
		}
		if d.publicRoster != nil {
			for _, id := range d.publicRoster.memberIDs() {
				addMember(id)
			}
			pubPeers = d.publicRoster.snapshot(time.Now())
		}
		sort.Strings(pubMembers)
	}
	accountID, deviceName, _ := d.account.identityHint()
	d.privateMu.Unlock()
	d.mu.RLock()
	defer d.mu.RUnlock()
	if d.mux != nil {
		listenAddr = d.mux.ListenAddr()
	}
	apiPort := d.apiPort
	if apiPort == 0 {
		apiPort = d.cfg.APIPort
	}
	writeJSON(w, map[string]any{
		"role":                  d.cfg.Role,
		"version":               d.cfg.RunningVersion,
		"voice_strict_sig":      os.Getenv("SALP_VOICE_STRICT_SIG") == "1",
		"voice_strict_replay":   os.Getenv("SALP_VOICE_STRICT_REPLAY") == "1",
		"update":                d.updateStatusSnapshot(),
		"peer_id":               d.ident.PeerID,
		"account_id":            accountID,
		"device_name":           deviceName,
		"public_network":        fabricReady,
		"public_group":          "public",
		"public_group_members":  pubMembers,
		"public_peers":          pubPeers,
		"network":               name,
		"joined":                joined,
		"network_owner":         owner,
		"private_network":       private,
		"shared_fabric":         private,
		"network_start_failed":  startFailure != "",
		"network_start_failure": startFailure,
		"fabric_ready":          fabricReady,
		"fabric_ipv4":           fabricIPv4,
		"fabric_listen_port":    fabricListenPort,
		"listen_addr":           listenAddr,
		"api_port":              apiPort,
		"has_global_ipv6":       d.netProf.HasGlobalIPv6,
		"is_dual_stack":         d.netProf.IsDualStack,
		"plugins":               len(d.manager.List()),
		"mailbox":               d.mailbox.Len(),
		"uptime_secs":           int(time.Since(d.started).Seconds()),
		"mode":                  d.cfg.Mode,
	})
}

func (d *Node) handleNetGrade(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	d.mu.RLock()
	peers := append([]string(nil), d.cfg.Peers...)
	d.mu.RUnlock()
	prof, autoRole, err := transport.EvaluateNodeGradeWithOptions(r.Context(), transport.GradeOptions{Seeds: peers, AllowEdgeRelay: d.cfg.AllowEdgeRelay, OnACPower: transport.PlatformOnACPower()})
	if err != nil {
		if r.Context().Err() != nil {
			http.Error(w, "network assessment timed out", http.StatusGatewayTimeout)
			return
		}
		d.mu.RLock()
		prof = d.netProf
		d.mu.RUnlock()
		autoRole = routing.RoleLeaf
	} else {
		d.mu.Lock()
		d.netProf = prof
		d.mu.Unlock()
	}
	writeJSON(w, map[string]any{
		"active_role":       d.router.Role().Role,
		"recommended_role":  autoRole,
		"connectivity":      prof,
		"probe_available":   err == nil,
		"dual_stack_bridge": d.mux != nil && len(d.cfg.BridgeDestinations) > 0 && d.router.Role().Role == routing.RoleEdgeRelay && prof.IsDualStack,
	})
}

func (d *Node) handleTraffic(w http.ResponseWriter, r *http.Request) {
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
		if req.MaxRelayRatio < 0.05 || req.MaxRelayRatio > 0.80 {
			http.Error(w, "ratio out of range", http.StatusBadRequest)
			return
		}
		if r.URL.Query().Get("dry_run") == "true" {
			writeJSON(w, map[string]any{"dry_run": true, "max_relay_ratio": req.MaxRelayRatio})
			return
		}
		d.shaper.SetMaxRelayRatio(req.MaxRelayRatio)
		writeJSON(w, map[string]any{"ok": true, "shaper": d.shaper.Snapshot()})
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (d *Node) handleFallbackCheck(w http.ResponseWriter, r *http.Request) {
	if r.Method != "GET" {
		http.Error(w, "method not allowed", 405)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	res, err := d.fallback.CheckMirrors(ctx, d.cfg.CoreSequence)
	if err != nil {
		http.Error(w, "no verified fallback mirror available", 503)
		return
	}
	writeJSON(w, res)
}

func (d *Node) handleFallbackRecover(w http.ResponseWriter, r *http.Request) {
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

func (d *Node) handlePlugins(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	records := d.manager.List()
	for i, rec := range records {
		copy := proto.CloneOf(rec)
		copy.ArtifactPath = ""
		records[i] = copy
	}
	writeJSON(w, map[string]any{"plugins": records})
}

func (d *Node) handlePluginInstall(w http.ResponseWriter, r *http.Request) {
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

func (d *Node) handlePluginGrant(w http.ResponseWriter, r *http.Request) {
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

func (d *Node) handlePluginAction(w http.ResponseWriter, r *http.Request) {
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

func (d *Node) handleJoin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Invite string `json:"invite"`
	}
	if err := onboardingJSON(w, r, &req); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	dryRun := r.URL.Query().Get("dry_run") == "true"
	if strings.HasPrefix(strings.TrimSpace(req.Invite), invitePrefix) {
		n, err := readInvitation(d.ident, req.Invite, time.Now())
		if err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		d.privateMu.Lock()
		defer d.privateMu.Unlock()
		if err := d.validatePrivateTransport(n); err != nil {
			http.Error(w, err.Error(), 409)
			return
		}
		if dryRun {
			writeJSON(w, map[string]any{"dry_run": true, "network_name": n.Name})
			return
		}
		if d.privateNet != nil || d.cfg.NetworkName != "" {
			http.Error(w, "profile already joined", 409)
			return
		}
		if err = d.activatePrivateNetwork(r.Context(), n); err != nil {
			reportPrivateFailure(w, "join", privateFailureCode(err), err)
			return
		}
		// F3 (REPORT-3 §2): joined/fabric_ready are config state, not link
		// state; carry the signed probe result plus a hint so callers can
		// distinguish a dead fabric link from "not yet probed".
		probeCtx, probeCancel := context.WithTimeout(r.Context(), 3*time.Second)
		probe := d.probeLinkWith(probeCtx, d.privateNet, d.privateMux)
		probeCancel()
		probe["hint"] = "POST /api/network/probe for authoritative link state"
		writeJSON(w, map[string]any{"joined": true, "network_name": n.Name, "link_probe": probe})
		return
	}
	rawInvite := strings.TrimSpace(req.Invite)
	if strings.HasPrefix(strings.ToUpper(rawInvite), "INV4") {
		// SALP-L9: the netauth root-signed short INV4 is tried first; the
		// identity-layer INV4 JSON dialect falls through when the code is
		// not a compact id.token pair and is reported as unsigned.
		if inviteID, _, derr := netauth.DecodeJoinInviteShort(rawInvite); derr == nil {
			if !dryRun {
				http.Error(w, "INV4 require an enrollment service; use a device-bound private invitation for this setup", http.StatusNotImplemented)
				return
			}
			writeJSON(w, map[string]any{"ok": true, "dry_run": true, "signed": true, "invite_id": inviteID})
			return
		}
	}
	tok, err := identity.ParseInviteCode(req.Invite)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if !dryRun {
		http.Error(w, "INV3/INV4 require an enrollment service; use a device-bound private invitation for this setup", http.StatusNotImplemented)
		return
	}
	writeJSON(w, map[string]any{"ok": true, "dry_run": true, "signed": false, "invite_id": tok.InviteID, "network_id": tok.NetworkID, "bootstrap_peers": tok.BootstrapPeers})
}

// driveStreamProtocolID carries the drive plugin's wire ops (list/get_chunk)
// over mux streams; the plugin's own Serve handles them peer-to-peer
// (SALP #107 follow-up).
const driveStreamProtocolID = "/salp/official/drive/1.0"

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func (d *Node) handleCommunityIndex(w http.ResponseWriter, r *http.Request) {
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

func (d *Node) handleCommunityMerge(w http.ResponseWriter, r *http.Request) {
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

func (d *Node) handleChunk(w http.ResponseWriter, r *http.Request) {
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

func (d *Node) handleCommunityInstall(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		PluginID     string          `json:"plugin_id"`
		Version      string          `json:"version"`
		Capabilities []pb.Capability `json:"capabilities"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	if req.PluginID == "" || req.Version == "" {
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
	if principal := requestGrant(r); principal.ID != "" && !principal.allows("admin") {
		if !validName.MatchString(req.PluginID) || !validName.MatchString(req.Version) || req.PluginID == "." || req.PluginID == ".." || req.Version == "." || req.Version == ".." || len(req.Capabilities) != 0 || entry.GetManifest().GetRuntimeType() != pb.RuntimeType_RUNTIME_WASM_SANDBOX {
			http.Error(w, "scoped installation is sandbox-only and grants no capabilities", 403)
			return
		}
		if existing, ok := d.manager.Get(req.PluginID); ok && (existing.GetTrustTier() != pb.TrustTier_TRUST_TIER_COMMUNITY || !bytes.Equal(existing.GetManifest().GetPublisherPubkey(), entry.GetManifest().GetPublisherPubkey())) {
			http.Error(w, "cannot replace another publisher's plugin", 403)
			return
		}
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

func (d *Node) handleOfficialIndex(w http.ResponseWriter, r *http.Request) {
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
	// SALP-L32: annotate staleness so callers do not treat a signature-
	// verified but window-exceeded persisted index as fresh.
	var annotated map[string]any
	if json.Unmarshal(raw, &annotated) == nil {
		annotated["stale"] = d.official.Stale()
		if rem, rerr := json.Marshal(annotated); rerr == nil {
			raw = rem
		}
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(raw)
}

func (d *Node) handleOfficialIndexApply(w http.ResponseWriter, r *http.Request) {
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

func (d *Node) handlePluginRevocations(w http.ResponseWriter, r *http.Request) {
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

func (d *Node) handleOfficialPluginStage(w http.ResponseWriter, r *http.Request) {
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

func (d *Node) handleOfficialPluginActivate(w http.ResponseWriter, r *http.Request) {
	d.officialSlotAction(w, r, false)
}

func (d *Node) handleOfficialPluginRollback(w http.ResponseWriter, r *http.Request) {
	d.officialSlotAction(w, r, true)
}

func (d *Node) officialSlotAction(w http.ResponseWriter, r *http.Request, rollback bool) {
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

func (d *Node) installActiveOfficialSlot(ctx context.Context, pluginID string) (*pb.PluginRecord, error) {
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
