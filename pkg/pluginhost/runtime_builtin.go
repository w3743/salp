package pluginhost

import (
	"context"
	"errors"
	"net"
	"sync"

	"github.com/w3743/salp/pkg/pluginhost/pb"
)

// BuiltinPlugin is a plugin statically compiled into the host binary. The
// single-file desktop build registers its official plugins this way and talks
// to them over in-memory pipes.
type BuiltinPlugin interface {
	Manifest() *pb.PluginManifest
	Serve(ctx context.Context, conn net.Conn) error
}

// BuiltinRuntime is the in-memory runtime_builtin adapter. It owns the static
// plugin registry and opens net.Pipe streams without touching IPC sockets.
type BuiltinRuntime struct {
	mu      sync.RWMutex
	plugins map[string]BuiltinPlugin
	conns   map[string][]net.Conn
	serving map[string]bool
}

// NewBuiltinRuntime creates an empty builtin runtime.
func NewBuiltinRuntime() *BuiltinRuntime {
	return &BuiltinRuntime{
		plugins: make(map[string]BuiltinPlugin),
		conns:   make(map[string][]net.Conn),
		serving: make(map[string]bool),
	}
}

// Register registers a statically compiled plugin.
func (r *BuiltinRuntime) Register(p BuiltinPlugin) error {
	if p == nil || p.Manifest() == nil || p.Manifest().GetPluginId() == "" {
		return errors.New("pluginhost: invalid builtin plugin")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	id := p.Manifest().GetPluginId()
	if _, exists := r.plugins[id]; exists {
		return errors.New("pluginhost: builtin plugin already registered")
	}
	r.plugins[id] = p
	return nil
}

// Manifest returns the manifest of a registered builtin plugin.
func (r *BuiltinRuntime) Manifest(pluginID string) (*pb.PluginManifest, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	p, ok := r.plugins[pluginID]
	if !ok {
		return nil, false
	}
	return p.Manifest(), true
}

// Plugins returns the registered builtin plugin IDs.
func (r *BuiltinRuntime) Plugins() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]string, 0, len(r.plugins))
	for id := range r.plugins {
		out = append(out, id)
	}
	return out
}

// builtinPeerIDKey carries the mux stream peer identity into a builtin
// plugin's Serve context (SALP-M14 item 4): the manager injects it at
// OpenStream time so per-peer policy becomes possible without a wire change.
type builtinPeerIDKey struct{}

// PeerIDFromContext returns the peer identity of the stream a builtin plugin
// is serving; empty when the caller did not inject one.
func PeerIDFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	id, _ := ctx.Value(builtinPeerIDKey{}).(string)
	return id
}

// OpenStream opens one in-memory pipe to a builtin plugin, starting its Serve
// loop if not already running. The first call owns the plugin lifetime.
func (r *BuiltinRuntime) OpenStream(ctx context.Context, pluginID string) (net.Conn, error) {
	client, server := net.Pipe()
	r.mu.Lock()
	p, ok := r.plugins[pluginID]
	if !ok {
		r.mu.Unlock()
		_ = client.Close()
		_ = server.Close()
		return nil, errors.New("pluginhost: builtin plugin not registered")
	}
	if !r.serving[pluginID] {
		r.serving[pluginID] = true
		go func() {
			// Serve until the runtime context is cancelled or the plugin returns.
		}()
	}
	r.conns[pluginID] = append(r.conns[pluginID], client)
	r.mu.Unlock()
	go func() {
		_ = p.Serve(ctx, server)
		_ = server.Close()
		_ = client.Close()
		r.mu.Lock()
		list := r.conns[pluginID]
		kept := list[:0]
		for _, c := range list {
			if c != client {
				kept = append(kept, c)
			}
		}
		if len(kept) == 0 {
			delete(r.conns, pluginID)
		} else {
			r.conns[pluginID] = kept
		}
		r.mu.Unlock()
	}()
	return client, nil
}

// ClosePlugin closes all active streams for pluginID.
func (r *BuiltinRuntime) ClosePlugin(pluginID string) error {
	r.mu.Lock()
	list := r.conns[pluginID]
	delete(r.conns, pluginID)
	r.mu.Unlock()
	var firstErr error
	for _, c := range list {
		if err := c.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// Close closes all tracked streams.
func (r *BuiltinRuntime) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	for id, list := range r.conns {
		for _, c := range list {
			_ = c.Close()
		}
		delete(r.conns, id)
	}
	return nil
}
