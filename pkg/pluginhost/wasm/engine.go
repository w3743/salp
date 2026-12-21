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
	"github.com/metacubex/wazero/sys"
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

type pluginInstance struct {
	rt       wazero.Runtime
	compiled wazero.CompiledModule
	mod      api.Module
	ctx      context.Context
	cancel   context.CancelFunc
	// callSem serializes calls into a single module instance because Go wasip1
	// linear memory and runtime state are single-threaded.
	callSem chan struct{}
}

// Engine owns isolated per-plugin wazero runtimes sharing a compilation cache.
// A slow or spinning plugin cannot hold a global engine lock across
// compilation, instantiation, execution, or teardown.
type Engine struct {
	cfg   Config
	cache wazero.CompilationCache

	mu       sync.Mutex
	plugins  map[string]*pluginInstance
	starting map[string]context.CancelFunc
	closed   bool

	hostsMu sync.RWMutex
	hosts   map[string]Host
}

func (e *Engine) runtimeConfig() wazero.RuntimeConfig {
	// WithCloseOnContextDone forces wazero to insert periodic close/context
	// checks so Config.Timeout and caller deadlines interrupt pure-guest loops.
	return wazero.NewRuntimeConfig().
		WithMemoryLimitPages(e.cfg.MaxMemoryPages).
		WithCloseOnContextDone(true).
		WithCompilationCache(e.cache)
}

// NewEngine creates a sandbox engine. No filesystem or network mounts are
// configured on the runtime or module configs.
func NewEngine(cfg Config) (*Engine, error) {
	cfg = cfg.withDefaults()
	return &Engine{
		cfg:      cfg,
		cache:    wazero.NewCompilationCache(),
		plugins:  make(map[string]*pluginInstance),
		starting: make(map[string]context.CancelFunc),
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
	closed := e.closed
	e.mu.Unlock()
	if closed {
		return errors.New("wasm: engine closed")
	}
	ctx, cancel := withDefaultTimeout(context.Background(), e.cfg.Timeout)
	defer cancel()
	rt := wazero.NewRuntimeWithConfig(ctx, e.runtimeConfig())
	defer rt.Close(context.Background())
	compiled, err := rt.CompileModule(ctx, wasmBytes)
	if err != nil {
		return fmt.Errorf("wasm: compile: %w", err)
	}
	_ = compiled.Close(context.Background())
	return nil
}

// Instantiate compiles and instantiates a plugin module inside its own isolated
// wazero runtime with the Salp host functions injected. The module has no
// filesystem mounts. If ctx has no earlier deadline, instantiation and _start
// execution are bounded by Config.Timeout.
func (e *Engine) Instantiate(ctx context.Context, pluginID string, wasmBytes []byte, host Host) error {
	if e == nil {
		return errors.New("wasm: nil engine")
	}
	if pluginID == "" || len(wasmBytes) == 0 {
		return errors.New("wasm: plugin id and module required")
	}
	pluginCtx, pluginCancel := context.WithCancel(context.Background())
	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		pluginCancel()
		return errors.New("wasm: engine closed")
	}
	if _, exists := e.plugins[pluginID]; exists {
		e.mu.Unlock()
		pluginCancel()
		return fmt.Errorf("wasm: plugin %q already instantiated", pluginID)
	}
	if _, busy := e.starting[pluginID]; busy {
		e.mu.Unlock()
		pluginCancel()
		return fmt.Errorf("wasm: plugin %q already instantiating", pluginID)
	}
	e.starting[pluginID] = pluginCancel
	e.mu.Unlock()

	cleanupStart := func() {
		e.mu.Lock()
		delete(e.starting, pluginID)
		e.mu.Unlock()
	}

	instCtx, instCancel := withDefaultTimeout(ctx, e.cfg.Timeout)
	stopAfter := context.AfterFunc(pluginCtx, instCancel)
	defer func() {
		stopAfter()
		instCancel()
	}()

	rt := wazero.NewRuntimeWithConfig(instCtx, e.runtimeConfig())
	if err := instantiateWASI(instCtx, rt); err != nil {
		_ = rt.Close(context.Background())
		pluginCancel()
		cleanupStart()
		return err
	}
	if err := registerHostModule(instCtx, rt, e); err != nil {
		_ = rt.Close(context.Background())
		pluginCancel()
		cleanupStart()
		return fmt.Errorf("wasm: init host: %w", err)
	}

	// Register host before _start/_initialize runs so plugins can call host
	// functions (e.g. salp_http_register_site) during initialization.
	e.hostsMu.Lock()
	e.hosts[pluginID] = host
	e.hostsMu.Unlock()
	dropHost := func() {
		e.hostsMu.Lock()
		delete(e.hosts, pluginID)
		e.hostsMu.Unlock()
	}

	compiled, err := rt.CompileModule(instCtx, wasmBytes)
	if err != nil {
		dropHost()
		_ = rt.Close(context.Background())
		pluginCancel()
		cleanupStart()
		return fmt.Errorf("wasm: compile: %w", err)
	}
	mod, err := instantiateModuleWithWASIStart(instCtx, rt, compiled, "salp-plugin-"+pluginID)
	if err != nil {
		dropHost()
		_ = compiled.Close(context.Background())
		_ = rt.Close(context.Background())
		pluginCancel()
		cleanupStart()
		return fmt.Errorf("wasm: instantiate: %w", err)
	}

	pi := &pluginInstance{
		rt:       rt,
		compiled: compiled,
		mod:      mod,
		ctx:      pluginCtx,
		cancel:   pluginCancel,
		callSem:  make(chan struct{}, 1),
	}
	e.mu.Lock()
	delete(e.starting, pluginID)
	if e.closed || pluginCtx.Err() != nil {
		e.mu.Unlock()
		dropHost()
		_ = mod.Close(context.Background())
		_ = compiled.Close(context.Background())
		_ = rt.Close(context.Background())
		pluginCancel()
		return fmt.Errorf("wasm: instantiate canceled for plugin %q", pluginID)
	}
	e.plugins[pluginID] = pi
	e.mu.Unlock()
	return nil
}

// ClosePlugin closes and forgets a plugin and interrupts any active call or
// in-flight instantiation for that plugin.
func (e *Engine) ClosePlugin(pluginID string) error {
	if e == nil {
		return nil
	}
	e.mu.Lock()
	pi := e.plugins[pluginID]
	delete(e.plugins, pluginID)
	startCancel := e.starting[pluginID]
	delete(e.starting, pluginID)
	e.mu.Unlock()

	e.hostsMu.Lock()
	delete(e.hosts, pluginID)
	e.hostsMu.Unlock()

	if startCancel != nil {
		startCancel()
	}
	if pi == nil {
		return nil
	}
	pi.cancel()
	return closePluginInstance(context.Background(), pi)
}

func closePluginInstance(ctx context.Context, pi *pluginInstance) error {
	var firstErr error
	if pi.mod != nil {
		// Use ExitCodeContextCanceled instead of Close (exit code 0) so an
		// in-flight call interrupted by teardown is never mistaken for a clean
		// Go wasip1 proc_exit(0).
		if err := pi.mod.CloseWithExitCode(ctx, sys.ExitCodeContextCanceled); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if pi.compiled != nil {
		if err := pi.compiled.Close(ctx); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if pi.rt != nil {
		if err := pi.rt.Close(ctx); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// Close shuts down all plugins, interrupts any active calls or instantiations,
// and closes the shared compilation cache.
func (e *Engine) Close(ctx context.Context) error {
	if e == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return nil
	}
	e.closed = true
	plugins := e.plugins
	starting := e.starting
	e.plugins = make(map[string]*pluginInstance)
	e.starting = make(map[string]context.CancelFunc)
	cache := e.cache
	e.mu.Unlock()

	e.hostsMu.Lock()
	e.hosts = make(map[string]Host)
	e.hostsMu.Unlock()

	for _, cancel := range starting {
		cancel()
	}
	for _, pi := range plugins {
		pi.cancel()
	}
	var firstErr error
	for _, pi := range plugins {
		if err := closePluginInstance(ctx, pi); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if cache != nil {
		if err := cache.Close(ctx); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}
