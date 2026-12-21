package wasm

import (
	"context"
	"errors"
	"fmt"

	"github.com/metacubex/wazero/api"
)

// SiteCASHost extends Host with content-addressed storage, KV prefix scanning,
// and decentralized website registration/response capabilities. Existing Host
// implementations that do not implement SiteCASHost remain fully valid.
type SiteCASHost interface {
	CASPutBlock(ctx context.Context, data []byte) (hash string, err error)
	CASGetBlock(ctx context.Context, hash string) ([]byte, error)
	KVScan(ctx context.Context, prefix string) ([]byte, error)
	HTTPRegisterSite(ctx context.Context, siteName string, mode int) error
	HTTPRespond(ctx context.Context, requestID uint32, status int, headersJSON []byte, body []byte) error
}

func siteHostForModule(e *Engine, mod api.Module) SiteCASHost {
	h := hostForModule(e, mod)
	if h == nil {
		return nil
	}
	sh, _ := h.(SiteCASHost)
	return sh
}

func registerSiteAndCASFunctions(e *Engine, add func(name string, params []api.ValueType, fn api.GoModuleFunc)) {
	i32 := api.ValueTypeI32

	// salp_cas_put_block(data_ptr, data_len, out_hash_ptr, out_hash_cap) -> i32
	add("salp_cas_put_block", []api.ValueType{i32, i32, i32, i32}, func(ctx context.Context, mod api.Module, stack []uint64) {
		sh := siteHostForModule(e, mod)
		if sh == nil {
			stack[0] = neg32(-1)
			return
		}
		data, ok := readGuestBytes(mod, uint32(stack[0]), uint32(stack[1]))
		if !ok {
			stack[0] = neg32(-3)
			return
		}
		hash, err := sh.CASPutBlock(ctx, data)
		if err != nil {
			stack[0] = neg32(-2)
			return
		}
		stack[0] = uint64(writeGuest(mod, uint32(stack[2]), uint32(stack[3]), []byte(hash)))
	})

	// salp_cas_get_block(hash_ptr, hash_len, out_ptr, out_cap) -> i32
	add("salp_cas_get_block", []api.ValueType{i32, i32, i32, i32}, func(ctx context.Context, mod api.Module, stack []uint64) {
		sh := siteHostForModule(e, mod)
		if sh == nil {
			stack[0] = neg32(-1)
			return
		}
		hash, ok := readGuestString(mod, uint32(stack[0]), uint32(stack[1]))
		if !ok {
			stack[0] = neg32(-3)
			return
		}
		raw, err := sh.CASGetBlock(ctx, hash)
		if err != nil {
			stack[0] = neg32(-2)
			return
		}
		stack[0] = uint64(writeGuest(mod, uint32(stack[2]), uint32(stack[3]), raw))
	})

	// salp_kv_scan(prefix_ptr, prefix_len, out_ptr, out_cap) -> i32
	add("salp_kv_scan", []api.ValueType{i32, i32, i32, i32}, func(ctx context.Context, mod api.Module, stack []uint64) {
		sh := siteHostForModule(e, mod)
		if sh == nil {
			stack[0] = neg32(-1)
			return
		}
		prefix, ok := readGuestString(mod, uint32(stack[0]), uint32(stack[1]))
		if !ok {
			stack[0] = neg32(-3)
			return
		}
		raw, err := sh.KVScan(ctx, prefix)
		if err != nil {
			stack[0] = neg32(-2)
			return
		}
		stack[0] = uint64(writeGuest(mod, uint32(stack[2]), uint32(stack[3]), raw))
	})

	// salp_http_register_site(site_name_ptr, site_name_len, mode) -> i32
	add("salp_http_register_site", []api.ValueType{i32, i32, i32}, func(ctx context.Context, mod api.Module, stack []uint64) {
		sh := siteHostForModule(e, mod)
		if sh == nil {
			stack[0] = neg32(-1)
			return
		}
		siteName, ok := readGuestString(mod, uint32(stack[0]), uint32(stack[1]))
		if !ok {
			stack[0] = neg32(-3)
			return
		}
		if err := sh.HTTPRegisterSite(ctx, siteName, int(int32(stack[2]))); err != nil {
			stack[0] = neg32(-2)
			return
		}
		stack[0] = 0
	})

	// salp_http_respond(req_id, status, headers_ptr, headers_len, body_ptr, body_len) -> i32
	add("salp_http_respond", []api.ValueType{i32, i32, i32, i32, i32, i32}, func(ctx context.Context, mod api.Module, stack []uint64) {
		sh := siteHostForModule(e, mod)
		if sh == nil {
			stack[0] = neg32(-1)
			return
		}
		headers, ok1 := readGuestBytes(mod, uint32(stack[2]), uint32(stack[3]))
		body, ok2 := readGuestBytes(mod, uint32(stack[4]), uint32(stack[5]))
		if !ok1 || !ok2 {
			stack[0] = neg32(-3)
			return
		}
		if err := sh.HTTPRespond(ctx, uint32(stack[0]), int(int32(stack[1])), headers, body); err != nil {
			stack[0] = neg32(-2)
			return
		}
		stack[0] = 0
	})
}

// DispatchHTTP invokes a sandboxed WASM plugin's exported "salp_on_http_request"
// handler so community developers can host full dynamic websites inside wazero.
// All guest invocations (salp_alloc, salp_on_http_request, salp_free) share the
// bounded call context so Config.Timeout and plugin teardown interrupt loops.
func (e *Engine) DispatchHTTP(ctx context.Context, pluginID string, reqID uint32, method, path string, body []byte) error {
	if e == nil {
		return errors.New("wasm: nil engine")
	}
	e.mu.Lock()
	pi := e.plugins[pluginID]
	e.mu.Unlock()
	if pi == nil || pi.mod == nil {
		return fmt.Errorf("wasm: plugin %q not running", pluginID)
	}
	mod := pi.mod

	handler := mod.ExportedFunction("salp_on_http_request")
	if handler == nil {
		return fmt.Errorf("wasm: plugin %q does not export salp_on_http_request", pluginID)
	}
	mem := mod.Memory()
	if mem == nil {
		return fmt.Errorf("wasm: plugin %q exports no linear memory", pluginID)
	}

	callCtx, cancel := withDefaultTimeout(ctx, e.cfg.Timeout)
	stopAfter := context.AfterFunc(pi.ctx, cancel)
	defer func() {
		stopAfter()
		cancel()
	}()

	select {
	case pi.callSem <- struct{}{}:
		defer func() { <-pi.callSem }()
	case <-callCtx.Done():
		return fmt.Errorf("wasm: salp_on_http_request waiting for plugin %q: %w", pluginID, callCtx.Err())
	}

	totalLen := uint32(len(method) + len(path) + len(body))
	var basePtr uint32 = 1024
	var freeFn api.Function
	if allocFn := mod.ExportedFunction("salp_alloc"); allocFn != nil && totalLen > 0 {
		res, err := allocFn.Call(callCtx, uint64(totalLen))
		if pi.ctx.Err() != nil {
			if err == nil {
				err = pi.ctx.Err()
			}
			return fmt.Errorf("wasm: salp_alloc canceled: %w", err)
		}
		err = tolerateGoWasip1Close(err)
		if err != nil || len(res) == 0 {
			return fmt.Errorf("wasm: salp_alloc failed: %w", err)
		}
		basePtr = uint32(res[0])
		freeFn = mod.ExportedFunction("salp_free")
	}
	if freeFn != nil && totalLen > 0 {
		defer func() {
			if callCtx.Err() == nil {
				_, _ = freeFn.Call(callCtx, uint64(basePtr), uint64(totalLen))
			}
		}()
	}

	mPtr := basePtr
	pPtr := mPtr + uint32(len(method))
	bPtr := pPtr + uint32(len(path))
	if len(method) > 0 && !mem.Write(mPtr, []byte(method)) {
		return errors.New("wasm: failed writing HTTP method into guest memory")
	}
	if len(path) > 0 && !mem.Write(pPtr, []byte(path)) {
		return errors.New("wasm: failed writing HTTP path into guest memory")
	}
	if len(body) > 0 && !mem.Write(bPtr, body) {
		return errors.New("wasm: failed writing HTTP body into guest memory")
	}

	res, err := handler.Call(
		callCtx,
		uint64(reqID),
		uint64(mPtr), uint64(len(method)),
		uint64(pPtr), uint64(len(path)),
		uint64(bPtr), uint64(len(body)),
	)
	if len(res) > 0 && int32(uint32(res[0])) < 0 {
		return fmt.Errorf("wasm: salp_on_http_request returned error %d", int32(uint32(res[0])))
	}
	if pi.ctx.Err() != nil {
		if err == nil {
			err = pi.ctx.Err()
		}
		return fmt.Errorf("wasm: salp_on_http_request canceled: %w", err)
	}
	if err = tolerateGoWasip1Close(err); err != nil {
		return fmt.Errorf("wasm: salp_on_http_request trap: %w", err)
	}
	return nil
}
