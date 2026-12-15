// Command salp-desktop is the single-file Windows desktop distribution. It
// hosts the official plugins statically (build tag builtin_official_plugins)
// and serves a host-controlled loopback console. Official/unofficial badges
// are rendered only by this host shell, never by plugin front-end code.
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"html"
	"html/template"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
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
	"github.com/w3743/salp/pkg/updater"
	"github.com/w3743/salp/plugins/webui"
)

// Build-time release metadata and trust root injected by build.ps1 via -ldflags.
var (
	EmbeddedBuildSignPub        string
	buildChannel                string
	buildSequence               string
	EmbeddedReleaseTrustRootB64 string
	EmbeddedOwnerReleasePolicy  string
	EmbeddedMeshConfigB64       string
	EmbeddedFixedNetworkB64     string
)

type desktop struct {
	manager   *pluginhost.Manager
	sealer    sealer.Sealer
	ident     *identity.NodeIdentity
	mailbox   *mailbox.Store
	router    *routing.Router
	shaper    *routing.IdleUploadShaper
	casStore  *cas.Store
	casSwarm  *cas.SwarmFetcher
	gateway   *gateway.Gateway
	shell     *webui.Shell
	community *updater.IndexStore
	official  *updater.OfficialIndexStore
	chunks    *updater.ChunkStore
	slots     *updater.PluginSlotStore
	dataDir   string
	csrf      string
	started   time.Time
}

func main() {
	listen := flag.String("listen", "127.0.0.1:8848", "loopback listen address")
	dataDir := flag.String("data-dir", "", "data directory")
	rootsFlag := flag.String("root-public-keys", "", "comma-separated base64url offline root public keys")
	flag.Parse()

	dir := *dataDir
	if dir == "" {
		if d, err := os.UserConfigDir(); err == nil {
			dir = filepath.Join(d, "salp", "desktop")
		} else {
			dir = filepath.Join(os.TempDir(), "salp-desktop")
		}
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		log.Fatalf("salp-desktop: data dir: %v", err)
	}
	seal, err := sealer.NewPlatformSealer(sealer.SealerConfig{Dir: filepath.Join(dir, "sealer")})
	if err != nil {
		log.Fatalf("salp-desktop: sealer: %v", err)
	}
	ident, err := identity.LoadOrInitIdentity(seal, filepath.Join(dir, "identity"))
	if err != nil {
		log.Fatalf("salp-desktop: identity: %v", err)
	}
	// The desktop build trusts the built-in global network root configured at
	// build time; an empty trust store still labels non-official code clearly.
	trust := identity.NewTrustStore()
	if strings.TrimSpace(EmbeddedReleaseTrustRootB64) != "" {
		if rawRoot, rErr := base64.RawURLEncoding.DecodeString(strings.TrimSpace(EmbeddedReleaseTrustRootB64)); rErr == nil {
			var doc struct {
				RootPublicKeys []string `json:"root_public_keys"`
			}
			if json.Unmarshal(rawRoot, &doc) == nil {
				for _, rk := range doc.RootPublicKeys {
					if pk, pErr := base64.RawURLEncoding.DecodeString(strings.TrimSpace(rk)); pErr == nil && len(pk) == ed25519.PublicKeySize {
						_ = trust.AddRoot(pk)
					}
				}
			}
		}
	}
	for _, raw := range strings.Split(*rootsFlag, ",") {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		pub, err := base64.RawURLEncoding.DecodeString(raw)
		if err != nil || len(pub) != ed25519.PublicKeySize {
			log.Fatalf("salp-desktop: invalid root public key %q", raw)
		}
		_ = trust.AddRoot(pub)
	}
	mb, err := mailbox.NewStore(filepath.Join(dir, "mailbox"))
	if err != nil {
		log.Fatalf("salp-desktop: mailbox: %v", err)
	}
	netProf, autoRole, _ := transport.EvaluateNodeGrade(context.Background(), nil)
	if autoRole == "" {
		autoRole = routing.RoleLeaf
	}
	rtr := routing.NewRouter(autoRole)
	shaper := routing.NewIdleUploadShaper(netProf.MeasuredUpBps, 0.30)
	rtr.RegisterQuotaHook(shaper)
	casStore, err := cas.OpenStore(filepath.Join(dir, "cas"), cas.DefaultBlockSize)
	if err != nil {
		log.Fatalf("salp-desktop: cas: %v", err)
	}
	casSwarm := cas.NewSwarmFetcher(casStore, nil, 8)
	manager, err := pluginhost.NewManager(filepath.Join(dir, "plugins"), trust)
	if err != nil {
		log.Fatalf("salp-desktop: plugin host: %v", err)
	}
	manager.ConfigureRuntime(ident, nil, mb, nil)
	bundle := buildBuiltinBundle(ident, mb, rtr)
	for _, p := range bundle.Plugins {
		if err := manager.RegisterBuiltin(p); err != nil {
			log.Fatalf("salp-desktop: register builtin: %v", err)
		}
	}
	csrf, err := randomToken()
	if err != nil {
		log.Fatalf("salp-desktop: csrf token: %v", err)
	}
	community, err := updater.OpenIndexStore(filepath.Join(dir, "community-index"), updater.NewCommunityGuard(trust, updater.CommunityLimits{}))
	if err != nil {
		log.Fatalf("salp-desktop: community index: %v", err)
	}
	chunks, err := updater.OpenChunkStore(filepath.Join(dir, "chunks"), 4<<20)
	if err != nil {
		log.Fatalf("salp-desktop: chunk store: %v", err)
	}
	official, err := updater.OpenOfficialIndexStore(filepath.Join(dir, "official-index"), trust)
	if err != nil {
		log.Fatalf("salp-desktop: official index: %v", err)
	}
	slots, err := updater.OpenPluginSlotStore(filepath.Join(dir, "slots"))
	if err != nil {
		log.Fatalf("salp-desktop: plugin slots: %v", err)
	}
	d := &desktop{
		manager: manager, sealer: seal, ident: ident, mailbox: mb, router: rtr,
		shaper: shaper, casStore: casStore, casSwarm: casSwarm, shell: bundle.Shell,
		community: community, official: official, chunks: chunks, slots: slots,
		dataDir: dir, csrf: csrf, started: time.Now(),
	}
	d.gateway = gateway.NewGateway(gateway.Config{
		ConsoleHandler: d.consoleMux(),
		CASStore:       d.casStore,
		CASSwarm:       d.casSwarm,
	})

	host, _, err := net.SplitHostPort(*listen)
	if err != nil {
		log.Fatalf("salp-desktop: listen: %v", err)
	}
	if ip := net.ParseIP(host); host != "localhost" && (ip == nil || !ip.IsLoopback()) {
		log.Fatalf("salp-desktop: refusing non-loopback listen address %q", *listen)
	}
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		log.Fatalf("salp-desktop: listen: %v", err)
	}
	srv := &http.Server{Handler: d.routes(), ReadHeaderTimeout: 10 * time.Second}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	}()
	log.Printf("salp-desktop console: http://%s (peer %s)", ln.Addr(), ident.PeerID)
	log.Printf("salp-desktop local csrf token: %s", csrf)
	if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
		log.Fatalf("salp-desktop: serve: %v", err)
	}
	_ = manager.WASM().Close(context.Background())
}

func (d *desktop) ensureShell() *webui.Shell {
	if d.shell == nil {
		peerID := ""
		if d.ident != nil {
			peerID = d.ident.PeerID
		}
		d.shell = webui.NewShell(peerID)
	}
	return d.shell
}

func (d *desktop) routes() http.Handler {
	if d.gateway != nil {
		return d.gateway
	}
	return d.consoleMux()
}

func (d *desktop) consoleMux() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", d.handleIndex)
	mux.Handle("/p", d.ensureShell())
	mux.Handle("/p/", d.ensureShell())
	mux.HandleFunc("/api/status", d.handleStatus)
	mux.HandleFunc("/api/plugins", d.handlePlugins)
	mux.HandleFunc("/api/plugins/install", d.handleInstall)
	mux.HandleFunc("/api/chunks/", d.handleChunk)
	mux.HandleFunc("/api/community/install", d.handleCommunityInstall)
	mux.HandleFunc("/api/community-index/merge", d.handleCommunityMerge)
	mux.HandleFunc("/api/official-index", d.handleOfficialIndex)
	mux.HandleFunc("/api/official-index/apply", d.handleOfficialIndexApply)
	mux.HandleFunc("/api/official-plugin/stage", d.handleOfficialPluginStage)
	mux.HandleFunc("/api/official-plugin/activate", d.handleOfficialPluginActivate)
	mux.HandleFunc("/api/official-plugin/rollback", d.handleOfficialPluginRollback)
	return d.securityHeaders(mux)
}

func (d *desktop) handleCommunityMerge(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !d.sameOrigin(r) && r.Header.Get("X-Salp-CSRF") != d.csrf {
		http.Error(w, "cross-origin request rejected", http.StatusForbidden)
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
	writeJSON(w, map[string]any{"ok": true})
}

func (d *desktop) handleOfficialIndex(w http.ResponseWriter, r *http.Request) {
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

func (d *desktop) handleOfficialIndexApply(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !d.sameOrigin(r) && r.Header.Get("X-Salp-CSRF") != d.csrf {
		http.Error(w, "cross-origin request rejected", http.StatusForbidden)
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
	d.syncShellMounts()
	writeJSON(w, map[string]any{
		"ok": true, "sequence": entry.GetSequence(),
		"revoked_hashes": len(entry.GetRevokedPluginHashes()),
	})
}

func (d *desktop) handleOfficialPluginStage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !d.sameOrigin(r) && r.Header.Get("X-Salp-CSRF") != d.csrf {
		http.Error(w, "cross-origin request rejected", http.StatusForbidden)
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
	tmp, err := os.CreateTemp(d.dataDir, ".stage-*")
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	tmpName := tmp.Name()
	_, _ = tmp.Write(artifact)
	_ = tmp.Close()
	defer os.Remove(tmpName)
	tier, err := pluginhost.VerifyPluginPackage(manifest, tmpName, d.manager.Trust())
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

func (d *desktop) handleOfficialPluginActivate(w http.ResponseWriter, r *http.Request) {
	d.officialSlotAction(w, r, false)
}

func (d *desktop) handleOfficialPluginRollback(w http.ResponseWriter, r *http.Request) {
	d.officialSlotAction(w, r, true)
}

func (d *desktop) officialSlotAction(w http.ResponseWriter, r *http.Request, rollback bool) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !d.sameOrigin(r) && r.Header.Get("X-Salp-CSRF") != d.csrf {
		http.Error(w, "cross-origin request rejected", http.StatusForbidden)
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

func (d *desktop) installActiveOfficialSlot(ctx context.Context, pluginID string) (*pb.PluginRecord, error) {
	slotInfo, _, artifact, err := d.slots.Active(pluginID)
	if err != nil {
		return nil, err
	}
	if len(slotInfo.Manifest) == 0 {
		return nil, errors.New("slot has no manifest")
	}
	manifest, err := pluginhost.UnmarshalManifestJSON(slotInfo.Manifest)
	if err != nil {
		return nil, err
	}
	tmpDir, err := os.MkdirTemp(d.dataDir, ".official-install-*")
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

func (d *desktop) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		http.SetCookie(w, &http.Cookie{
			Name: "salp_session", Value: d.csrf, Path: "/", HttpOnly: true,
			SameSite: http.SameSiteStrictMode,
		})
		next.ServeHTTP(w, r)
	})
}

func (d *desktop) sameOrigin(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin == "" {
		// Non-browser clients (salpctl) must present the session token header.
		return r.Header.Get("X-Salp-CSRF") == d.csrf
	}
	u, err := url.Parse(origin)
	if err != nil {
		return false
	}
	return strings.EqualFold(u.Host, r.Host)
}

func (d *desktop) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	data := struct {
		PeerID    string
		Plugins   []*pb.PluginRecord
		Community []*pb.CommunityIndexEntry
		CSRF      string
	}{PeerID: d.ident.PeerID, Plugins: d.manager.List(), Community: d.community.List(), CSRF: d.csrf}
	if err := indexTemplate.Execute(w, data); err != nil {
		log.Printf("render: %v", err)
	}
}

func (d *desktop) handleStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	writeJSON(w, map[string]any{
		"peer_id": d.ident.PeerID, "plugins": len(d.manager.List()),
		"uptime_secs": int(time.Since(d.started).Seconds()),
	})
}

func (d *desktop) handlePlugins(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	writeJSON(w, map[string]any{"plugins": d.manager.List()})
}

func (d *desktop) handleInstall(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !d.sameOrigin(r) {
		http.Error(w, "cross-origin request rejected", http.StatusForbidden)
		return
	}
	var req struct {
		Path string `json:"path"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024)).Decode(&req); err != nil || req.Path == "" {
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

func (d *desktop) handleChunk(w http.ResponseWriter, r *http.Request) {
	hash := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(r.URL.Path, "/api/chunks/")))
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
		if !d.sameOrigin(r) && r.Header.Get("X-Salp-CSRF") != d.csrf {
			http.Error(w, "cross-origin request rejected", http.StatusForbidden)
			return
		}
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
			http.Error(w, "chunk hash mismatch", http.StatusBadRequest)
			return
		}
		writeJSON(w, map[string]any{"ok": true, "hash": got})
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (d *desktop) handleCommunityInstall(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	isForm := strings.HasPrefix(r.Header.Get("Content-Type"), "application/x-www-form-urlencoded")
	var pluginID, version string
	var reqCaps []*pb.Capability
	if isForm {
		if err := r.ParseForm(); err != nil {
			http.Error(w, "invalid form", http.StatusBadRequest)
			return
		}
		if !d.sameOrigin(r) && r.FormValue("csrf") != d.csrf {
			http.Error(w, "cross-origin request rejected", http.StatusForbidden)
			return
		}
		pluginID = r.FormValue("plugin_id")
		version = r.FormValue("version")
	} else {
		if !d.sameOrigin(r) && r.Header.Get("X-Salp-CSRF") != d.csrf {
			http.Error(w, "cross-origin request rejected", http.StatusForbidden)
			return
		}
		var req struct {
			PluginID     string          `json:"plugin_id"`
			Version      string          `json:"version"`
			Capabilities []pb.Capability `json:"capabilities"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}
		pluginID, version = req.PluginID, req.Version
		for i := range req.Capabilities {
			reqCaps = append(reqCaps, &pb.Capability{Type: req.Capabilities[i].GetType(), Scope: req.Capabilities[i].GetScope()})
		}
	}
	if pluginID == "" || version == "" {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	var entry *pb.CommunityIndexEntry
	for _, e := range d.community.List() {
		if e.GetManifest().GetPluginId() == pluginID && e.GetManifest().GetVersion() == version {
			entry = e
			break
		}
	}
	if entry == nil {
		http.Error(w, "plugin not found in community index", http.StatusNotFound)
		return
	}
	manifest := entry.GetManifest()
	if len(reqCaps) == 0 {
		for _, c := range manifest.GetCapabilities() {
			reqCaps = append(reqCaps, &pb.Capability{Type: c.GetType(), Scope: c.GetScope()})
		}
	}
	artifact, err := d.chunks.Assemble(entry.GetChunkHashes())
	if err != nil {
		http.Error(w, "artifact chunks unavailable: "+err.Error(), http.StatusConflict)
		return
	}
	sum := sha256.Sum256(artifact)
	if manifest.GetArtifactSize() != 0 && uint64(len(artifact)) != manifest.GetArtifactSize() {
		http.Error(w, "artifact size mismatch", http.StatusBadRequest)
		return
	}
	if hex.EncodeToString(sum[:]) != strings.ToLower(manifest.GetArtifactSha256()) {
		http.Error(w, "artifact hash mismatch", http.StatusBadRequest)
		return
	}
	tmpDir, err := os.MkdirTemp(d.dirForTemp(), ".install-*")
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	defer os.RemoveAll(tmpDir)
	manifestRaw, err := pluginhost.MarshalManifestJSON(manifest)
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
	caps := make([]pb.Capability, 0, len(reqCaps))
	for _, c := range reqCaps {
		caps = append(caps, pb.Capability{Type: c.GetType(), Scope: c.GetScope()})
	}
	rec, err := d.manager.InstallPlugin(r.Context(), tmpDir, caps)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := d.manager.StartPlugin(r.Context(), pluginID); err != nil {
		http.Error(w, "installed but start failed: "+err.Error(), http.StatusBadRequest)
		return
	}
	d.syncShellMounts()
	if isForm {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	writeJSON(w, rec)
}

func (d *desktop) dirForTemp() string {
	// os.TempDir is acceptable for the short-lived package staging directory;
	// installed artifacts are moved into the manager data dir.
	return os.TempDir()
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func randomToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func (d *desktop) syncShellMounts() {
	sh := d.ensureShell()
	active := make(map[string]bool)
	for _, rec := range d.manager.List() {
		id := strings.ToLower(rec.GetPluginId())
		active[id] = true
		already := false
		for _, m := range sh.ListMounted() {
			if m.PluginID == id {
				already = true
				break
			}
		}
		if already {
			continue
		}
		rCopy := rec
		_ = sh.Mount(webui.MountedPlugin{
			PluginID:    id,
			Name:        rCopy.GetManifest().GetName(),
			Version:     rCopy.GetVersion(),
			TrustTier:   rCopy.GetTrustTier(),
			PublisherFP: webui.PublisherFingerprint(rCopy.GetManifest().GetPublisherPubkey()),
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				_, _ = w.Write([]byte("<!doctype html><html><body><h2>" + html.EscapeString(rCopy.GetManifest().GetName()) + " (" + html.EscapeString(rCopy.GetVersion()) + ")</h2></body></html>"))
			}),
		})
	}
	for _, m := range sh.ListMounted() {
		if !active[m.PluginID] {
			sh.Unmount(m.PluginID)
		}
	}
}

var indexTemplate = template.Must(template.New("index").Funcs(template.FuncMap{
	"tierLabel":   webui.TierLabel,
	"tierBadge":   webui.TierBadgeClass,
	"fingerprint": webui.PublisherFingerprint,
}).Parse(`<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8"><title>樽海鞘 Salp</title>
<style>
body{font-family:system-ui,sans-serif;margin:0;background:#f5f7fa;color:#1f2933}
header{background:#12263f;color:#fff;padding:14px 24px;display:flex;justify-content:space-between}
main{padding:24px;max-width:1000px;margin:0 auto}
.card{background:#fff;border-radius:10px;padding:18px;margin-bottom:18px;box-shadow:0 1px 3px rgba(0,0,0,.08)}
.badge-official{background:#1f7a4d;color:#fff;padding:2px 8px;border-radius:999px;font-size:12px}
.badge-unofficial{background:#8a4b08;color:#fff;padding:2px 8px;border-radius:999px;font-size:12px}
table{width:100%;border-collapse:collapse}th,td{text-align:left;padding:8px;border-bottom:1px solid #e5e7eb}
.small{font-size:12px;color:#6b7280}
</style></head><body>
<header><strong>樽海鞘 Salp 控制台</strong><span><a href="/p/" style="color:#93c5fd;margin-right:12px">插件工作区</a> 节点 {{.PeerID}}</span></header>
<main>
<div class="card"><h2>官方协作工作区</h2>
<p><a href="/p/im/">即时通讯 / 群聊</a> · <a href="/p/voice/">低延迟语音</a> · <a href="/p/drive/">加密云盘</a> · <a href="/p/ledger/">贡献值账本</a></p>
</div>
<div class="card"><h2>插件市场</h2>
<p class="small">以下「官方 / 非官方」标志由底座宿主直接渲染，插件前端无法伪造。</p>
<table><thead><tr><th>插件</th><th>版本</th><th>来源</th><th>发布者指纹</th><th>权限</th></tr></thead><tbody>
{{range .Plugins}}<tr>
<td>{{.Manifest.Name}} <span class="small">({{.PluginId}})</span></td>
<td>{{.Version}}</td>
<td><span class="{{tierBadge .TrustTier}}">{{tierLabel .TrustTier}}</span></td>
<td class="small">{{fingerprint .Manifest.PublisherPubkey}}</td>
<td class="small">{{range .GrantedCapabilities}}{{.Type}}:{{.Scope}} {{end}}</td>
</tr>{{else}}<tr><td colspan="5">尚未安装插件</td></tr>{{end}}
</tbody></table>
</div>
<div class="card"><h2>社区插件（非官方）</h2>
<p class="small">社区索引由已入网发布者签名；以下列表同样由宿主渲染，非官方插件无法伪造官方标志。</p>
<table><thead><tr><th>插件</th><th>版本</th><th>来源</th><th>发布者指纹</th><th>体积</th><th>权限</th><th>操作</th></tr></thead><tbody>
{{range .Community}}<tr>
<td>{{.Manifest.Name}} <span class="small">({{.Manifest.PluginId}})</span></td>
<td>{{.Manifest.Version}}</td>
<td><span class="badge-unofficial">非官方</span></td>
<td class="small">{{fingerprint .Manifest.PublisherPubkey}}</td>
<td class="small">{{.Manifest.ArtifactSize}} B</td>
<td class="small">{{range .Manifest.Capabilities}}{{.Type}}:{{.Scope}} {{end}}</td>
<td><form method="post" action="/api/community/install">
<input type="hidden" name="csrf" value="{{$.CSRF}}">
<input type="hidden" name="plugin_id" value="{{.Manifest.PluginId}}">
<input type="hidden" name="version" value="{{.Manifest.Version}}">
<button type="submit">安装</button></form></td>
</tr>{{else}}<tr><td colspan="7">暂无社区插件索引条目</td></tr>{{end}}
</tbody></table>
</div>
</main></body></html>`))
