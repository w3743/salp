// Package wasm implements the community plugin WASM sandbox built on wazero.
// WASM plugins have no direct filesystem or socket access; all capabilities
// are mediated through controlled host functions.
package wasm

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/metacubex/wazero"
	"github.com/metacubex/wazero/api"
	"github.com/metacubex/wazero/imports/wasi_snapshot_preview1"
)

func neg32(v int32) uint64 { return uint64(v) }

// Config bounds WASM plugin resource usage.
type Config struct {
	MaxMemoryPages uint32
	Timeout        time.Duration
	KVQuotaBytes   int64
}

func (c Config) withDefaults() Config {
	if c.MaxMemoryPages == 0 {
		c.MaxMemoryPages = 256 // 16 MiB (64KiB pages)
	}
	if c.Timeout <= 0 {
		c.Timeout = 5 * time.Second
	}
	if c.KVQuotaBytes == 0 {
		c.KVQuotaBytes = 1 << 20
	}
	return c
}

// Engine owns a wazero runtime and instantiated plugin modules.
type Engine struct {
	cfg Config

	mu        sync.Mutex
	runtime   wazero.Runtime
	modules   map[string]map[string]api.Module // pluginID -> instance name -> module
	compiled  map[string]wazero.CompiledModule
	hostsMu   sync.RWMutex
	hosts     map[string]Host
	hostReady bool
	closed    bool
}

// NewEngine creates a sandbox engine. No filesystem or network mounts are
// configured on the runtime or module configs.
func NewEngine(cfg Config) (*Engine, error) {
	cfg = cfg.withDefaults()
	ctx := context.Background()
	rConfig := wazero.NewRuntimeConfig().WithMemoryLimitPages(cfg.MaxMemoryPages)
	rt := wazero.NewRuntimeWithConfig(ctx, rConfig)
	// WASI is provided without preopened directories, arguments or environment
	// variables, so plugins compiled for wasip1 can run without host filesystem
	// or process-state access.
	if _, err := wasi_snapshot_preview1.Instantiate(ctx, rt); err != nil {
		_ = rt.Close(ctx)
		return nil, fmt.Errorf("wasm: init wasi: %w", err)
	}
	return &Engine{
		cfg:      cfg,
		runtime:  rt,
		modules:  make(map[string]map[string]api.Module),
		compiled: make(map[string]wazero.CompiledModule),
		hosts:    make(map[string]Host),
	}, nil
}

// Config returns the effective sandbox configuration.
func (e *Engine) Config() Config { return e.cfg }

// Validate compiles wasmBytes without instantiating it, rejecting malformed
// or oversized modules. Only the WebAssembly core feature set is accepted.
func (e *Engine) Validate(wasmBytes []byte) error {
	if e == nil {
		return errors.New("wasm: nil engine")
	}
	if len(wasmBytes) == 0 {
		return errors.New("wasm: empty module")
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return errors.New("wasm: engine closed")
	}
	compiled, err := e.runtime.CompileModule(context.Background(), wasmBytes)
	if err != nil {
		return fmt.Errorf("wasm: compile: %w", err)
	}
	_ = compiled.Close(context.Background())
	return nil
}

// Instantiate compiles and instantiates a plugin module with the Salp host
// functions injected. The module has no filesystem mounts.
func (e *Engine) Instantiate(ctx context.Context, pluginID string, wasmBytes []byte, host Host) error {
	if e == nil {
		return errors.New("wasm: nil engine")
	}
	if pluginID == "" || len(wasmBytes) == 0 {
		return errors.New("wasm: plugin id and module required")
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return errors.New("wasm: engine closed")
	}
	if _, exists := e.modules[pluginID]; exists {
		return fmt.Errorf("wasm: plugin %q already instantiated", pluginID)
	}
	if !e.hostReady {
		if err := registerHostModule(ctx, e); err != nil {
			return err
		}
		e.hostReady = true
	}
	e.hostsMu.Lock()
	e.hosts[pluginID] = host
	e.hostsMu.Unlock()
	compiled, err := e.runtime.CompileModule(ctx, wasmBytes)
	if err != nil {
		return fmt.Errorf("wasm: compile: %w", err)
	}
	modCfg := wazero.NewModuleConfig().WithName("salp-plugin-" + pluginID)
	// Deliberately no WithDir/WithFS: zero host filesystem mounts.
	mod, err := e.runtime.InstantiateModule(ctx, compiled, modCfg)
	if err != nil {
		_ = compiled.Close(ctx)
		return fmt.Errorf("wasm: instantiate: %w", err)
	}
	e.compiled[pluginID] = compiled
	e.modules[pluginID] = map[string]api.Module{mod.Name(): mod}
	return nil
}

// ClosePlugin closes and forgets all instances of a plugin.
func (e *Engine) ClosePlugin(pluginID string) error {
	if e == nil {
		return nil
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	ctx := context.Background()
	var firstErr error
	for name, mod := range e.modules[pluginID] {
		if err := mod.Close(ctx); err != nil && firstErr == nil {
			firstErr = err
		}
		delete(e.modules[pluginID], name)
	}
	delete(e.modules, pluginID)
	e.hostsMu.Lock()
	delete(e.hosts, pluginID)
	e.hostsMu.Unlock()
	if c := e.compiled[pluginID]; c != nil {
		if err := c.Close(ctx); err != nil && firstErr == nil {
			firstErr = err
		}
		delete(e.compiled, pluginID)
	}
	return firstErr
}

// Close shuts down all plugins and the wazero runtime.
func (e *Engine) Close(ctx context.Context) error {
	if e == nil {
		return nil
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return nil
	}
	e.closed = true
	for id := range e.modules {
		for _, mod := range e.modules[id] {
			_ = mod.Close(ctx)
		}
	}
	for _, c := range e.compiled {
		_ = c.Close(ctx)
	}
	e.modules = make(map[string]map[string]api.Module)
	e.compiled = make(map[string]wazero.CompiledModule)
	return e.runtime.Close(ctx)
}
