// Package easytier isolates the LGPL-3.0 easytier-go dependency behind the
// OverlayBackend adapter interface.
package easytier

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"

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
	mu       sync.Mutex
	host     *corehost.Host
	instance *corehost.Instance
	peers    []string
	started  bool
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
	sockets := &startupSockets{failures: make(map[string]error)}
	host, err := corehost.New(ctx, corehost.Options{Platform: platform.Services{Sockets: sockets}})
	if err != nil {
		return fmt.Errorf("easytier: create host: %w", err)
	}
	instance, err := host.CreateInstanceTOML(ctx, cfg.NetworkName, "", toml)
	if err == nil {
		err = instance.Start(ctx)
	}
	if err != nil {
		_ = host.Close(context.Background())
		return fmt.Errorf("easytier: start instance: %w", errors.Join(err, sockets.finish(cfg.Listeners)))
	}
	sockets.finish(nil)
	a.host = host
	a.instance = instance
	a.peers = append([]string(nil), cfg.Peers...)
	a.started = true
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

// Close stops the instance and host.
func (a *Adapter) Close() error {
	a.mu.Lock()
	instance, host := a.instance, a.host
	a.instance, a.host = nil, nil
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
		b.WriteString("\n[secure_mode]\n")
		b.WriteString("enabled = true\n")
		b.WriteString("local_private_key = " + tomlQuote(base64.StdEncoding.EncodeToString(key.Bytes())) + "\n")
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

// ErrListenerInUse marks a confirmed collision on the sole configured listener.
// A caller choosing an automatic port can retry without parsing WASM error text.
var ErrListenerInUse = errors.New("easytier: listener address in use")

// startupSockets preserves the OS bind error lost across the WASM boundary.
// Only attach errors for explicitly requested listeners during startup.
type startupSockets struct {
	netstd.SocketFactory
	mu       sync.Mutex
	failures map[string]error
}

func (s *startupSockets) ListenTCP(ctx context.Context, opts platform.TCPListenOptions) (net.Listener, error) {
	l, err := s.SocketFactory.ListenTCP(ctx, opts)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failures != nil && opts.Bind.LocalAddr != nil && opts.Purpose != platform.TCPListenHolePunch {
		s.failures["tcp://"+opts.Bind.LocalAddr.String()] = err
	}
	return l, err
}

func (s *startupSockets) finish(listeners []string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	defer func() { s.failures = nil }()
	for _, addr := range listeners {
		if err := s.failures[addr]; err != nil {
			if len(listeners) == 1 && listenerOccupied(addr, err) {
				return errors.Join(ErrListenerInUse, err)
			}
			return err
		}
	}
	return nil
}
