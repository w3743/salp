// Package easytier isolates the LGPL-3.0 easytier-go dependency behind the
// OverlayBackend adapter interface.
package easytier

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"

	corehost "github.com/easytier/easytier/easytier-go"
	"github.com/easytier/easytier/easytier-go/platform"
	"github.com/easytier/easytier/easytier-go/platform/netstd"

	"github.com/w3743/salp/pkg/transport"
)

// Adapter implements transport.OverlayBackend using an embedded EasyTier
// instance. It is the only Salp package that imports easytier-go.
type Adapter struct {
	mu        sync.Mutex
	host      *corehost.Host
	instance  *corehost.Instance
	peers     []string
	udpBinds  map[string]struct{}
	pathCache map[netip.Addr]transport.DatagramPath
	started   bool
}

// NewAdapter creates an unstarted EasyTier overlay adapter.
func NewAdapter() *Adapter { return &Adapter{} }

// Start creates and starts the embedded EasyTier instance.
func (a *Adapter) Start(ctx context.Context, cfg transport.GlobalMeshConfig) error {
	if ctx == nil {
		return errors.New("easytier: nil context")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.started {
		return errors.New("easytier: adapter already started")
	}
	if strings.TrimSpace(cfg.NetworkName) == "" {
		return errors.New("easytier: network_name required")
	}
	toml, err := buildInstanceTOML(cfg)
	if err != nil {
		return err
	}
	var (
		hostOpts corehost.Options
		tracker  *exclusiveSocketFactory
		expected []netip.AddrPort
	)
	if cfg.ExclusiveListeners {
		expected = expectedTCPListenerAddrs(cfg.Listeners)
		tracker = newExclusiveSocketFactory()
		hostOpts.Platform = platform.Services{Sockets: tracker}
	}
	host, err := corehost.New(ctx, hostOpts)
	if err != nil {
		return fmt.Errorf("easytier: create host: %w", err)
	}
	instance, err := host.CreateInstanceTOML(ctx, cfg.NetworkName, "", toml)
	if err == nil {
		err = instance.Start(ctx)
	}
	if tracker != nil {
		tracker.markStartFinished()
	}
	if err != nil {
		_ = host.Close(context.Background())
		if tracker != nil {
			return tracker.wrapStartError(err)
		}
		return fmt.Errorf("easytier: start instance: %w", err)
	}
	if tracker != nil {
		if verifyErr := tracker.verifyBound(expected); verifyErr != nil {
			_ = instance.Close(context.Background())
			_ = host.Close(context.Background())
			return verifyErr
		}
	}
	a.host = host
	a.instance = instance
	a.peers = append([]string(nil), cfg.Peers...)
	a.started = true
	// Surface easytier core events (peering, listener, route) in the salp log:
	// the collapsed probe stages and silent virtual mesh hid the failure mode.
	go func() {
		for ev := range instance.Events() {
			log.Printf("SALPDEBUG easytier event kind=%s: %s", ev.Kind, ev.Message)
		}
	}()
	return nil
}

// Dial opens a TCP connection through the overlay.
func (a *Adapter) Dial(ctx context.Context, addr string) (net.Conn, error) {
	a.mu.Lock()
	instance := a.instance
	a.mu.Unlock()
	if instance == nil {
		return nil, errors.New("easytier: adapter not started")
	}
	return instance.Dial(ctx, "tcp4", addr)
}

// Listen opens a TCP listener bound to the overlay on port.
func (a *Adapter) Listen(ctx context.Context, port uint16) (net.Listener, error) {
	a.mu.Lock()
	instance := a.instance
	a.mu.Unlock()
	if instance == nil {
		return nil, errors.New("easytier: adapter not started")
	}
	if port == 0 {
		return nil, errors.New("easytier: port is required")
	}
	return instance.Listen("tcp4", fmt.Sprintf("0.0.0.0:%d", port))
}

// AddPeers records additional peers discovered at runtime. The underlying
// easytier-go API only exposes peer injection at instance creation time, so
// the set is retained for the next instance restart; callers needing live
// injection should restart the adapter with the merged config.
func (a *Adapter) AddPeers(peers []string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	seen := make(map[string]struct{}, len(a.peers)+len(peers))
	for _, p := range a.peers {
		seen[p] = struct{}{}
	}
	for _, p := range peers {
		if p == "" {
			continue
		}
		if _, ok := seen[p]; ok {
			continue
		}
		seen[p] = struct{}{}
		a.peers = append(a.peers, p)
	}
	return nil
}

// Peers returns the recorded peer list.
func (a *Adapter) Peers() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]string(nil), a.peers...)
}

// RouteIPv4s returns deduplicated virtual IPv4 addresses visible in the EasyTier routing table.
func (a *Adapter) RouteIPv4s(ctx context.Context) ([]string, error) {
	a.mu.Lock()
	instance := a.instance
	a.mu.Unlock()
	if instance == nil {
		return nil, errors.New("easytier: adapter not started")
	}
	routes, err := instance.ListRoute(ctx)
	if err != nil {
		return nil, err
	}
	seen := make(map[string]struct{}, len(routes))
	out := make([]string, 0, len(routes))
	for _, route := range routes {
		addr := route.GetIpv4Addr().GetAddress().GetAddr()
		if addr == 0 {
			continue
		}
		var octets [4]byte
		binary.BigEndian.PutUint32(octets[:], addr)
		ip := netip.AddrFrom4(octets).String()
		if _, ok := seen[ip]; ok {
			continue
		}
		seen[ip] = struct{}{}
		out = append(out, ip)
	}
	return out, nil
}

// Close stops the instance and host.
func (a *Adapter) Close() error {
	a.mu.Lock()
	instance, host := a.instance, a.host
	a.instance, a.host = nil, nil
	a.udpBinds = nil
	a.pathCache = nil
	a.started = false
	a.mu.Unlock()
	var firstErr error
	if instance != nil {
		if err := instance.Close(context.Background()); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if host != nil {
		if err := host.Close(context.Background()); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func buildInstanceTOML(cfg transport.GlobalMeshConfig) (string, error) {
	var b strings.Builder
	if cfg.IPv4 == "" {
		b.WriteString("dhcp = true\n")
	} else {
		b.WriteString("ipv4 = " + tomlQuote(cfg.IPv4) + "\n")
	}
	if cfg.Hostname != "" {
		b.WriteString("hostname = " + tomlQuote(cfg.Hostname) + "\n")
	}
	if len(cfg.Listeners) > 0 {
		b.WriteString("listeners = " + tomlStringArray(cfg.Listeners) + "\n")
	}
	b.WriteString("\n[network_identity]\n")
	b.WriteString("network_name = " + tomlQuote(cfg.NetworkName) + "\n")
	b.WriteString("network_secret = " + tomlQuote(cfg.NetworkSecret) + "\n")
	for _, peer := range cfg.Peers {
		b.WriteString("\n[[peer]]\n")
		b.WriteString("uri = " + tomlQuote(peer) + "\n")
	}
	if cfg.Encryption != nil || cfg.DisableP2P {
		b.WriteString("\n[flags]\n")
		if cfg.Encryption != nil {
			b.WriteString(fmt.Sprintf("enable_encryption = %t\n", *cfg.Encryption))
		}
		if cfg.DisableP2P {
			b.WriteString("disable_p2p = true\n")
		}
	}
	if cfg.SecureMode {
		key, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return "", fmt.Errorf("easytier: generate secure-mode key: %w", err)
		}
		keyBytes := key.Bytes()
		defer clear(keyBytes)
		b.WriteString("\n[secure_mode]\n")
		b.WriteString("enabled = true\n")
		b.WriteString("local_private_key = " + tomlQuote(base64.StdEncoding.EncodeToString(keyBytes)) + "\n")
		b.WriteString("local_public_key = " + tomlQuote(base64.StdEncoding.EncodeToString(key.PublicKey().Bytes())) + "\n")
	}
	return b.String(), nil
}

func tomlQuote(value string) string {
	raw, err := json.Marshal(value)
	if err != nil {
		return `""`
	}
	return string(raw)
}

func tomlStringArray(values []string) string {
	parts := make([]string, 0, len(values))
	for _, value := range values {
		parts = append(parts, tomlQuote(value))
	}
	return "[" + strings.Join(parts, ", ") + "]"
}

// exclusiveSocketFactory wraps netstd.SocketFactory for direct listeners when
// GlobalMeshConfig.ExclusiveListeners is set. It forces exclusive binding on
// TCPListenDirect (SO_EXCLUSIVEADDRUSE on Windows; ReusePort disabled on Unix),
// records the real bound addresses, and captures the underlying bind error that
// easytier-go otherwise hides behind "status=-4: required listener failed to start".
type exclusiveSocketFactory struct {
	base netstd.SocketFactory

	mu            sync.Mutex
	startFinished bool
	bound         []netip.AddrPort
	firstErr      error
	addrInUseErr  error
}

func newExclusiveSocketFactory() *exclusiveSocketFactory {
	return &exclusiveSocketFactory{}
}

func (f *exclusiveSocketFactory) ConnectTCP(ctx context.Context, opts platform.TCPConnectOptions) (net.Conn, error) {
	return f.base.ConnectTCP(ctx, opts)
}

func (f *exclusiveSocketFactory) BindUDP(ctx context.Context, opts platform.UDPBindOptions) (net.PacketConn, error) {
	return f.base.BindUDP(ctx, opts)
}

func validateExclusiveTCPBindOptions(options platform.TCPBindOptions) error {
	if options.Context.SocketMark != nil || options.Context.NetNS != nil || options.BindDevice != nil {
		return errors.New("easytier: non-default TCP bind policy is not supported")
	}
	return nil
}

// tcpListenNetworkAndAddr selects an explicit address family ("tcp4"/"tcp6")
// instead of "tcp". On Linux, passing "tcp" with 0.0.0.0:P (especially
// IPv4-mapped 16-byte ::ffff:0.0.0.0 from EasyTier) causes Go to open a
// dual-stack [::]:P listener (IPV6_V6ONLY=0), which breaks IPv4 binding
// verification and self-collides with EasyTier's companion [::]:P listener.
func tcpListenNetworkAndAddr(opts platform.TCPListenOptions) (network, addr string) {
	network = "tcp"
	if opts.Bind.LocalAddr != nil {
		addr = opts.Bind.LocalAddr.String()
		if opts.Bind.LocalAddr.IP.To4() != nil {
			network = "tcp4"
		} else if opts.Bind.OnlyV6 || len(opts.Bind.LocalAddr.IP) > 0 {
			network = "tcp6"
		}
	}
	return network, addr
}

func (f *exclusiveSocketFactory) ListenTCP(ctx context.Context, opts platform.TCPListenOptions) (net.Listener, error) {
	if opts.Purpose != platform.TCPListenDirect {
		return f.base.ListenTCP(ctx, opts)
	}
	ln, err := listenExclusiveTCP(ctx, opts)
	f.mu.Lock()
	if !f.startFinished {
		if err != nil {
			if f.firstErr == nil {
				f.firstErr = err
			}
			if f.addrInUseErr == nil && isBindAddrInUse(err) {
				f.addrInUseErr = err
			}
		} else if ap, ok := listenerAddrPort(ln.Addr()); ok {
			f.bound = append(f.bound, ap)
		}
	}
	f.mu.Unlock()
	return ln, err
}

func (f *exclusiveSocketFactory) markStartFinished() {
	f.mu.Lock()
	f.startFinished = true
	f.mu.Unlock()
}

func (f *exclusiveSocketFactory) wrapStartError(startErr error) error {
	f.mu.Lock()
	bindErr := f.addrInUseErr
	if bindErr == nil {
		bindErr = f.firstErr
	}
	f.mu.Unlock()
	if bindErr == nil {
		return fmt.Errorf("easytier: start instance: %w", startErr)
	}
	if isBindAddrInUse(bindErr) {
		return fmt.Errorf("easytier: start instance: %w: %w: %w", startErr, transport.ErrAddrInUse, bindErr)
	}
	return fmt.Errorf("easytier: start instance: %w: %w", startErr, bindErr)
}

func (f *exclusiveSocketFactory) verifyBound(expected []netip.AddrPort) error {
	f.mu.Lock()
	bound := append([]netip.AddrPort(nil), f.bound...)
	bindErr := f.addrInUseErr
	if bindErr == nil {
		bindErr = f.firstErr
	}
	f.mu.Unlock()
	for _, want := range expected {
		if matchBoundAddr(bound, want) {
			continue
		}
		if bindErr != nil && isBindAddrInUse(bindErr) {
			return fmt.Errorf("easytier: listener %s not bound: %w: %w", want, transport.ErrAddrInUse, bindErr)
		}
		if bindErr != nil {
			return fmt.Errorf("easytier: listener %s not bound: %w: %w", want, transport.ErrListenerStateUnknown, bindErr)
		}
		return fmt.Errorf("easytier: listener %s not confirmed bound: %w", want, transport.ErrListenerStateUnknown)
	}
	return nil
}

func listenerAddrPort(addr net.Addr) (netip.AddrPort, bool) {
	if addr == nil {
		return netip.AddrPort{}, false
	}
	if tcp, ok := addr.(*net.TCPAddr); ok {
		return tcp.AddrPort(), true
	}
	ap, err := netip.ParseAddrPort(addr.String())
	return ap, err == nil
}

func expectedTCPListenerAddrs(listeners []string) []netip.AddrPort {
	var out []netip.AddrPort
	for _, raw := range listeners {
		u, err := url.Parse(raw)
		if err != nil || !strings.EqualFold(u.Scheme, "tcp") {
			continue
		}
		host, portStr, err := net.SplitHostPort(u.Host)
		if err != nil {
			continue
		}
		port, err := strconv.ParseUint(portStr, 10, 16)
		if err != nil || port == 0 {
			continue
		}
		ip, err := netip.ParseAddr(host)
		if err != nil {
			continue
		}
		out = append(out, netip.AddrPortFrom(ip.Unmap(), uint16(port)))
	}
	return out
}

func matchBoundAddr(bound []netip.AddrPort, want netip.AddrPort) bool {
	wantIP := want.Addr().Unmap()
	for _, got := range bound {
		if got.Port() != want.Port() {
			continue
		}
		gotIP := got.Addr().Unmap()
		if wantIP.IsUnspecified() {
			if wantIP.Is4() && gotIP.Is4() {
				return true
			}
			if wantIP.Is6() && gotIP.Is6() {
				return true
			}
			continue
		}
		if gotIP == wantIP {
			return true
		}
	}
	return false
}
