package node

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"unicode"

	"github.com/w3743/salp/pkg/sealer"
	"github.com/w3743/salp/pkg/transport"
	"github.com/w3743/salp/pkg/transport/easytier"
)

// sharedFabricName is a rendezvous namespace, not an authentication boundary.
const sharedFabricName = "salp-public-v1"
const fabricSettingsLabel = "network/shared-fabric-v1"

var relayDNS = regexp.MustCompile(`^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)

func validateRelayURI(raw string) (string, error) {
	invalid := errors.New("relay must be a tcp, udp, ws or wss URI with explicit host and port")
	if len(raw) > 512 || strings.ContainsFunc(raw, func(r rune) bool { return unicode.IsControl(r) || unicode.IsSpace(r) }) {
		return "", invalid
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || strings.ContainsAny(raw, "#%\\") {
		return "", invalid
	}
	switch u.Scheme {
	case "tcp", "udp":
		if u.Path != "" {
			return "", invalid
		}
	case "ws", "wss":
	default:
		return "", invalid
	}
	port, err := strconv.ParseUint(u.Port(), 10, 16)
	if err != nil || port == 0 {
		return "", invalid
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if ip, err := netip.ParseAddr(host); err == nil {
		ip = ip.Unmap()
		if ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast() || (ip.IsLoopback() && !allowLoopbackBootstrapForTest) {
			return "", invalid
		}
		host = ip.String()
	} else {
		if len(host) > 253 || host == "localhost" || strings.HasSuffix(host, ".localhost") {
			return "", invalid
		}
		for _, label := range strings.Split(host, ".") {
			if !relayDNS.MatchString(label) {
				return "", invalid
			}
		}
	}
	u.Host = net.JoinHostPort(host, strconv.FormatUint(port, 10))
	return u.String(), nil
}

func fabricPeers(raw []string) ([]string, error) {
	if len(raw) > 5 {
		return nil, errors.New("at most five relays are allowed")
	}
	out := make([]string, 0, len(raw))
	seen := map[string]bool{}
	for _, peer := range raw {
		uri, err := validateRelayURI(peer)
		if err != nil {
			return nil, err
		}
		if seen[uri] {
			return nil, errors.New("duplicate relay URI")
		}
		seen[uri] = true
		out = append(out, uri)
	}
	return out, nil
}

type fabricSettings struct {
	IPv4         string `json:"ipv4"`
	Relays       string `json:"relays"`
	IsolationKey string `json:"isolation_key,omitempty"`
}

func fabricSettingsPath(dir string) string { return filepath.Join(dir, "shared-fabric.sealed") }

func (f fabricSettings) apply(cfg Config) Config {
	cfg.SharedFabricIPv4, cfg.SharedFabricIsolationKey = f.IPv4, f.IsolationKey
	cfg.Peers = strings.FieldsFunc(f.Relays, func(r rune) bool { return r == '\n' || r == '\r' })
	for i, s := range cfg.Peers {
		cfg.Peers[i] = strings.Trim(s, " ")
	}
	return cfg
}

func defaultFabricIPv4(peerID string) string {
	h := sha256.Sum256([]byte("salp-fabric-address-v1:" + peerID))
	return netip.AddrFrom4([4]byte{100, 64 + h[0]&63, h[1], 1 + h[2]%254}).String()
}

func loadFabricSettings(ctx context.Context, cfg Config, seal sealer.Sealer) (Config, error) {
	// An explicit operator configuration always wins.
	if cfg.SharedFabricIPv4 != "" || cfg.SharedFabricListen || cfg.NetworkName != "" {
		return cfg, nil
	}
	blob, err := os.ReadFile(fabricSettingsPath(cfg.DataDir))
	if errors.Is(err, os.ErrNotExist) {
		return cfg, nil
	}
	if err != nil {
		return cfg, err
	}
	raw, err := seal.Unseal(ctx, fabricSettingsLabel, blob)
	if err != nil {
		return cfg, err
	}
	defer clear(raw)
	var f fabricSettings
	if err := json.Unmarshal(raw, &f); err != nil {
		return cfg, err
	}
	return f.apply(cfg), nil
}

// Must hold privateMu. Deliberately separate from invitation parsing: no invitation
// may make a desktop contact arbitrary relay addresses.
func (d *Node) configureDesktopFabric(w http.ResponseWriter, r *http.Request) {
	if d.cfg.Mode != "desktop" || d.fabric != nil || d.privateNet != nil || d.mux != nil {
		http.Error(w, "relay setup is only available before joining on an unconfigured desktop", 409)
		return
	}
	var f fabricSettings
	if err := onboardingJSON(w, r, &f); err != nil {
		http.Error(w, "invalid relay setup", 400)
		return
	}
	if f.IPv4 == "" {
		f.IPv4 = defaultFabricIPv4(d.ident.PeerID)
	}
	cfg := f.apply(d.cfg)
	fabric, err := cfg.sharedFabricConfig()
	if err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	if err := d.bootSharedFabric(fabric); err != nil {
		reportPrivateFailure(w, "fabric", "transport_failed", err)
		return
	}
	raw, err := json.Marshal(f)
	if err == nil {
		err = sealer.AtomicWriteSealedFile(r.Context(), d.sealer, fabricSettingsPath(cfg.DataDir), fabricSettingsLabel, raw, 0o600)
	}
	clear(raw)
	if err != nil {
		d.stopFabric()
		d.fabric, d.stopFabric, d.fabricRealm = nil, nil, ""
		reportPrivateFailure(w, "fabric", "storage_failed", err)
		return
	}
	// Keep physical bootstrap URLs separate from the generic operator config.
	d.fabricIPv4 = f.IPv4
	writeJSON(w, map[string]any{"configured": true})
}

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
	peers, err := fabricPeers(cfg.Peers)
	if err != nil {
		return transport.GlobalMeshConfig{}, err
	}
	name, secret := sharedFabricName, ""
	if cfg.SharedFabricIsolationKey != "" {
		key, err := decode32(cfg.SharedFabricIsolationKey)
		if err != nil || b64.EncodeToString(key[:]) != cfg.SharedFabricIsolationKey {
			return transport.GlobalMeshConfig{}, errors.New("self-hosted isolation requires a shared 32-byte key in base64url")
		}
		h := sha256.Sum256(append([]byte("salp-isolated-fabric-v1:"), key[:]...))
		name, secret = "salp-iso-"+hex.EncodeToString(h[:16]), cfg.SharedFabricIsolationKey
	}
	encryption := true
	fabric := transport.GlobalMeshConfig{
		NetworkName: name, NetworkSecret: secret, Encryption: &encryption,
		IPv4:  netip.PrefixFrom(ip, sharedFabricRange.Bits()).String(),
		Peers: peers,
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
	d.fabricRealm = cfg.NetworkName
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
	if p.FabricAddress != "" && (d.fabric == nil || p.FabricRealm != d.fabricRealm) {
		return errors.New("this private profile requires the same locally configured relay network")
	}
	if p.FabricAddress == "" && d.fabric != nil {
		return errors.New("standalone private profiles require a separate data directory without the shared fabric")
	}
	return nil
}
