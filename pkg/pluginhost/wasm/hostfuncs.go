package wasm

import (
	"context"
	"strings"

	"github.com/metacubex/wazero"
	"github.com/metacubex/wazero/api"
)

// Host is the controlled capability surface injected into WASM plugins. All
// filesystem, network, mailbox and KV access goes through this interface.
type Host interface {
	SelfIdentity(ctx context.Context) (peerID string, publicKey []byte, err error)
	VerifyPeer(ctx context.Context, peerID string, cert []byte) (bool, error)
	DialStream(ctx context.Context, peerID, protocolID, policy string) (uint64, error)
	StreamRead(ctx context.Context, handle uint64, p []byte) (int, error)
	StreamWrite(ctx context.Context, handle uint64, p []byte) (int, error)
	StreamClose(ctx context.Context, handle uint64) error
	MailboxPut(ctx context.Context, envelopeJSON []byte) error
	MailboxPull(ctx context.Context, protocolID, cursor string, limit int) ([]byte, error)
	KVGet(ctx context.Context, key string) ([]byte, bool, error)
	KVPut(ctx context.Context, key string, value []byte) error
	KVDelete(ctx context.Context, key string) error
	UIRespond(ctx context.Context, requestID uint32, status int, body []byte) error
}

const hostModuleName = "salp"

func hostForModule(e *Engine, mod api.Module) Host {
	id := strings.TrimPrefix(mod.Name(), "salp-plugin-")
	e.hostsMu.RLock()
	h := e.hosts[id]
	e.hostsMu.RUnlock()
	return h
}

func readGuestString(mod api.Module, ptr, length uint32) (string, bool) {
	if length == 0 {
		return "", true
	}
	if length > 16<<20 {
		return "", false
	}
	b, ok := mod.Memory().Read(ptr, length)
	if !ok {
		return "", false
	}
	return string(b), true
}

func readGuestBytes(mod api.Module, ptr, length uint32) ([]byte, bool) {
	if length > 16<<20 {
		return nil, false
	}
	b, ok := mod.Memory().Read(ptr, length)
	if !ok {
		return nil, false
	}
	return append([]byte(nil), b...), true
}

func writeGuest(mod api.Module, ptr, capacity uint32, data []byte) int32 {
	if uint32(len(data)) > capacity {
		return -4 // buffer too small
	}
	if len(data) == 0 {
		return 0
	}
	if !mod.Memory().Write(ptr, data) {
		return -2
	}
	return int32(len(data))
}

// registerHostModule registers the "salp" host module on a plugin's isolated
// wazero runtime, dispatching to that plugin's Host implementation.
func registerHostModule(ctx context.Context, rt wazero.Runtime, e *Engine) error {
	builder := rt.NewHostModuleBuilder(hostModuleName)
	i32 := api.ValueTypeI32
	add := func(name string, params []api.ValueType, fn api.GoModuleFunc) {
		builder.NewFunctionBuilder().WithGoModuleFunction(fn, params, []api.ValueType{i32}).Export(name)
	}
	// salp_self_identity(out_ptr, out_cap) -> i32
	add("salp_self_identity", []api.ValueType{i32, i32}, func(ctx context.Context, mod api.Module, stack []uint64) {
		outPtr, outCap := uint32(stack[0]), uint32(stack[1])
		h := hostForModule(e, mod)
		if h == nil {
			stack[0] = neg32(-1)
			return
		}
		peerID, pub, err := h.SelfIdentity(ctx)
		if err != nil {
			stack[0] = neg32(-2)
			return
		}
		payload := append([]byte(peerID+"\n"), pub...)
		stack[0] = uint64(writeGuest(mod, outPtr, outCap, payload))
	})
	// salp_verify_peer(peer_ptr, peer_len, out_ptr, out_cap) -> i32
	add("salp_verify_peer", []api.ValueType{i32, i32, i32, i32}, func(ctx context.Context, mod api.Module, stack []uint64) {
		peerPtr, peerLen, outPtr, outCap := uint32(stack[0]), uint32(stack[1]), uint32(stack[2]), uint32(stack[3])
		h := hostForModule(e, mod)
		if h == nil {
			stack[0] = neg32(-1)
			return
		}
		peer, ok := readGuestString(mod, peerPtr, peerLen)
		if !ok {
			stack[0] = neg32(-3)
			return
		}
		admitted, err := h.VerifyPeer(ctx, peer, nil)
		if err != nil {
			stack[0] = neg32(-2)
			return
		}
		if admitted {
			stack[0] = uint64(writeGuest(mod, outPtr, outCap, []byte("1")))
		} else {
			stack[0] = uint64(writeGuest(mod, outPtr, outCap, []byte("0")))
		}
	})
	// salp_verify_peer_cert(peer_ptr, peer_len, cert_ptr, cert_len, out_ptr, out_cap) -> i32
	// Same admission decision as salp_verify_peer but with the peer's admission
	// certificate bytes supplied (SALP-M2 option a): plugins needing cert
	// validity/expiry admission use this variant; the legacy function remains
	// a peer-ID revocation query.
	add("salp_verify_peer_cert", []api.ValueType{i32, i32, i32, i32, i32, i32}, func(ctx context.Context, mod api.Module, stack []uint64) {
		peerPtr, peerLen, certPtr, certLen, outPtr, outCap := uint32(stack[0]), uint32(stack[1]), uint32(stack[2]), uint32(stack[3]), uint32(stack[4]), uint32(stack[5])
		h := hostForModule(e, mod)
		if h == nil {
			stack[0] = neg32(-1)
			return
		}
		peer, ok := readGuestString(mod, peerPtr, peerLen)
		if !ok {
			stack[0] = neg32(-3)
			return
		}
		var cert []byte
		if certLen > 0 {
			cert, _ = readGuestBytes(mod, certPtr, certLen)
		}
		admitted, err := h.VerifyPeer(ctx, peer, cert)
		if err != nil {
			stack[0] = neg32(-2)
			return
		}
		if admitted {
			stack[0] = uint64(writeGuest(mod, outPtr, outCap, []byte("1")))
		} else {
			stack[0] = uint64(writeGuest(mod, outPtr, outCap, []byte("0")))
		}
	})
	// salp_stream_dial(peer_ptr, peer_len, proto_ptr, proto_len, policy_ptr, policy_len) -> handle
	add("salp_stream_dial", []api.ValueType{i32, i32, i32, i32, i32, i32}, func(ctx context.Context, mod api.Module, stack []uint64) {
		h := hostForModule(e, mod)
		if h == nil {
			stack[0] = neg32(-1)
			return
		}
		peer, ok1 := readGuestString(mod, uint32(stack[0]), uint32(stack[1]))
		proto, ok2 := readGuestString(mod, uint32(stack[2]), uint32(stack[3]))
		policy, ok3 := readGuestString(mod, uint32(stack[4]), uint32(stack[5]))
		if !ok1 || !ok2 || !ok3 {
			stack[0] = neg32(-3)
			return
		}
		handle, err := h.DialStream(ctx, peer, proto, policy)
		if err != nil {
			stack[0] = neg32(-2)
			return
		}
		if handle > 0x7fffffff {
			stack[0] = neg32(-2)
			return
		}
		stack[0] = uint64(int32(handle))
	})
	add("salp_stream_read", []api.ValueType{i32, i32, i32}, func(ctx context.Context, mod api.Module, stack []uint64) {
		h := hostForModule(e, mod)
		if h == nil {
			stack[0] = neg32(-1)
			return
		}
		handle, bufPtr, bufLen := uint64(uint32(stack[0])), uint32(stack[1]), uint32(stack[2])
		if bufLen > 16<<20 {
			stack[0] = neg32(-3)
			return
		}
		buf := make([]byte, bufLen)
		n, err := h.StreamRead(ctx, handle, buf)
		if err != nil {
			stack[0] = neg32(-2)
			return
		}
		if n < 0 || n > len(buf) {
			stack[0] = neg32(-2)
			return
		}
		if n > 0 && !mod.Memory().Write(bufPtr, buf[:n]) {
			stack[0] = neg32(-3)
			return
		}
		stack[0] = uint64(int32(n))
	})
	add("salp_stream_write", []api.ValueType{i32, i32, i32}, func(ctx context.Context, mod api.Module, stack []uint64) {
		h := hostForModule(e, mod)
		if h == nil {
			stack[0] = neg32(-1)
			return
		}
		handle := uint64(uint32(stack[0]))
		buf, ok := readGuestBytes(mod, uint32(stack[1]), uint32(stack[2]))
		if !ok {
			stack[0] = neg32(-3)
			return
		}
		n, err := h.StreamWrite(ctx, handle, buf)
		if err != nil {
			stack[0] = neg32(-2)
			return
		}
		stack[0] = uint64(int32(n))
	})
	add("salp_stream_close", []api.ValueType{i32}, func(ctx context.Context, mod api.Module, stack []uint64) {
		h := hostForModule(e, mod)
		if h == nil {
			stack[0] = neg32(-1)
			return
		}
		if err := h.StreamClose(ctx, uint64(uint32(stack[0]))); err != nil {
			stack[0] = neg32(-2)
			return
		}
		stack[0] = 0
	})
	add("salp_mailbox_put", []api.ValueType{i32, i32}, func(ctx context.Context, mod api.Module, stack []uint64) {
		h := hostForModule(e, mod)
		if h == nil {
			stack[0] = neg32(-1)
			return
		}
		env, ok := readGuestBytes(mod, uint32(stack[0]), uint32(stack[1]))
		if !ok {
			stack[0] = neg32(-3)
			return
		}
		if err := h.MailboxPut(ctx, env); err != nil {
			stack[0] = neg32(-2)
			return
		}
		stack[0] = 0
	})
	add("salp_mailbox_pull", []api.ValueType{i32, i32, i32, i32, i32, i32}, func(ctx context.Context, mod api.Module, stack []uint64) {
		h := hostForModule(e, mod)
		if h == nil {
			stack[0] = neg32(-1)
			return
		}
		proto, ok1 := readGuestString(mod, uint32(stack[0]), uint32(stack[1]))
		cursor, ok2 := readGuestString(mod, uint32(stack[2]), uint32(stack[3]))
		outPtr, outCap := uint32(stack[4]), uint32(stack[5])
		if !ok1 || !ok2 {
			stack[0] = neg32(-3)
			return
		}
		data, err := h.MailboxPull(ctx, proto, cursor, 64)
		if err != nil {
			stack[0] = neg32(-2)
			return
		}
		stack[0] = uint64(writeGuest(mod, outPtr, outCap, data))
	})
	add("salp_kv_get", []api.ValueType{i32, i32, i32, i32}, func(ctx context.Context, mod api.Module, stack []uint64) {
		h := hostForModule(e, mod)
		if h == nil {
			stack[0] = neg32(-1)
			return
		}
		key, ok := readGuestString(mod, uint32(stack[0]), uint32(stack[1]))
		if !ok {
			stack[0] = neg32(-3)
			return
		}
		val, found, err := h.KVGet(ctx, key)
		if err != nil {
			stack[0] = neg32(-2)
			return
		}
		if !found {
			stack[0] = neg32(-5)
			return
		}
		stack[0] = uint64(writeGuest(mod, uint32(stack[2]), uint32(stack[3]), val))
	})
	add("salp_kv_put", []api.ValueType{i32, i32, i32, i32}, func(ctx context.Context, mod api.Module, stack []uint64) {
		h := hostForModule(e, mod)
		if h == nil {
			stack[0] = neg32(-1)
			return
		}
		key, ok1 := readGuestString(mod, uint32(stack[0]), uint32(stack[1]))
		val, ok2 := readGuestBytes(mod, uint32(stack[2]), uint32(stack[3]))
		if !ok1 || !ok2 {
			stack[0] = neg32(-3)
			return
		}
		if err := h.KVPut(ctx, key, val); err != nil {
			stack[0] = neg32(-2)
			return
		}
		stack[0] = 0
	})
	add("salp_kv_delete", []api.ValueType{i32, i32}, func(ctx context.Context, mod api.Module, stack []uint64) {
		h := hostForModule(e, mod)
		if h == nil {
			stack[0] = neg32(-1)
			return
		}
		key, ok := readGuestString(mod, uint32(stack[0]), uint32(stack[1]))
		if !ok {
			stack[0] = neg32(-3)
			return
		}
		if err := h.KVDelete(ctx, key); err != nil {
			stack[0] = neg32(-2)
			return
		}
		stack[0] = 0
	})
	add("salp_ui_respond", []api.ValueType{i32, i32, i32, i32}, func(ctx context.Context, mod api.Module, stack []uint64) {
		h := hostForModule(e, mod)
		if h == nil {
			stack[0] = neg32(-1)
			return
		}
		body, ok := readGuestBytes(mod, uint32(stack[2]), uint32(stack[3]))
		if !ok {
			stack[0] = neg32(-3)
			return
		}
		if err := h.UIRespond(ctx, uint32(stack[0]), int(int32(stack[1])), body); err != nil {
			stack[0] = neg32(-2)
			return
		}
		stack[0] = 0
	})
	registerSiteAndCASFunctions(e, add)
	_, err := builder.Instantiate(ctx)
	if err != nil && !strings.Contains(err.Error(), "already instantiated") {
		return err
	}
	return nil
}
