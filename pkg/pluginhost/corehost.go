package pluginhost

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sync"

	"github.com/w3743/salp/pkg/identity"
	"github.com/w3743/salp/pkg/mailbox"
	"github.com/w3743/salp/pkg/pluginhost/pb"
	"github.com/w3743/salp/pkg/pluginhost/wasm"
	"github.com/w3743/salp/pkg/transport"
)

// CoreHost is the controlled capability surface exposed to plugins. Both the
// WASM sandbox host functions and the gRPC IPC runtime use this interface.
type CoreHost interface {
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

var _ CoreHost = (*LocalCoreHost)(nil)
var _ wasm.Host = (*LocalCoreHost)(nil)

// LocalCoreHost is an in-process CoreHost implementation owned by one plugin.
// Every call is gated by the plugin's TrustTier, publisher namespace and
// user-granted capabilities. KV keys are always prefixed with the plugin ID.
//
// KV volatility (SALP-M3 item 3, documented per the #113 deferral): the KV
// store is in-memory per host instance and a new host is created on every
// StartPlugin, so KV values are cleared by a process restart and by every
// stop/start cycle. The spec does not promise KV persistence. The
// host-level kvUsed quota accounting follows the values and is equally
// volatile; the guard's numeric-quota usage counter is likewise in-memory
// (see CapabilityGuard.Consume).
type LocalCoreHost struct {
	Identity     *identity.NodeIdentity
	Trust        *identity.TrustStore
	Mux          transport.StreamMux
	MuxProvider  func() transport.StreamMux
	Mailbox      *mailbox.Store
	Guard        *CapabilityGuard
	PluginID     string
	Tier         pb.TrustTier
	PublisherPub []byte
	KVQuotaBytes int64
	// UIRespondFunc receives the responding plugin's identity so the wiring
	// layer can enforce request ownership (SALP-L35).
	UIRespondFunc func(ctx context.Context, requestID uint32, pluginID string, status int, body []byte) error

	// EnabledFunc reports whether the owning plugin is currently enabled
	// (SALP-M16 item 2). Every CoreHost method entry consults it, so calls
	// that race or follow EnablePlugin(false) are refused at the guard
	// layer even while the runtime teardown is still in flight. A nil
	// EnabledFunc means always enabled.
	EnabledFunc func() bool

	mu         sync.Mutex
	kv         map[string][]byte
	kvUsed     int64
	streams    map[uint64]transport.Stream
	nextHandle uint64
}

// NewLocalCoreHost creates a capability-enforcing host for pluginID.
func NewLocalCoreHost(pluginID string, tier pb.TrustTier, publisherPub []byte, guard *CapabilityGuard) *LocalCoreHost {
	h := &LocalCoreHost{
		PluginID:     pluginID,
		Tier:         tier,
		PublisherPub: append([]byte(nil), publisherPub...),
		Guard:        guard,
		kv:           make(map[string][]byte),
		streams:      make(map[uint64]transport.Stream),
		nextHandle:   1,
	}
	return h
}

func (h *LocalCoreHost) check(capType, scope string) error {
	if h.Guard == nil {
		return fmt.Errorf("%w: no capability guard configured", ErrCapabilityDenied)
	}
	return h.Guard.CheckProtocol(h.PluginID, h.Tier, h.PublisherPub, capType, scope)
}

// checkEnabled is the SALP-M16 guard-layer fallback: once the owning
// plugin's record flips to disabled, every entry dispatch is refused here,
// independently of the runtime ClosePlugin teardown EnablePlugin also
// drives. This closes the race window where a captured host or a residual
// stream still outlives the disable decision.
func (h *LocalCoreHost) checkEnabled() error {
	if h.EnabledFunc != nil && !h.EnabledFunc() {
		return fmt.Errorf("pluginhost: plugin %q disabled", h.PluginID)
	}
	return nil
}

func (h *LocalCoreHost) SelfIdentity(ctx context.Context) (string, []byte, error) {
	if err := h.checkEnabled(); err != nil {
		return "", nil, err
	}
	if err := ctx.Err(); err != nil {
		return "", nil, err
	}
	if h.Identity == nil {
		return "", nil, errors.New("pluginhost: no node identity configured")
	}
	if h.Tier != pb.TrustTier_TRUST_TIER_OFFICIAL {
		if h.PluginID == "" || len(h.PublisherPub) != 32 {
			return "", nil, errors.New("pluginhost: invalid identity scope")
		}
		pub, err := h.Identity.ScopedPublicKey("plugin:" + hex.EncodeToString(h.PublisherPub) + ":" + h.PluginID)
		if err != nil {
			return "", nil, err
		}
		return identity.PeerIDFromPublic(pub), pub, nil
	}
	pub, err := h.Identity.PublicKey()
	if err != nil {
		return "", nil, err
	}
	return h.Identity.PeerID, pub, nil
}

func (h *LocalCoreHost) VerifyPeer(ctx context.Context, peerID string, cert []byte) (bool, error) {
	if err := h.checkEnabled(); err != nil {
		return false, err
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if h.Trust == nil {
		return true, nil
	}
	if len(cert) == 0 {
		return !h.Trust.IsRevokedPeer(peerID, nil), nil
	}
	var lastErr error
	for _, root := range h.Trust.Roots() {
		claims, err := identity.VerifyAdmissionCert(cert, root, nowFunc())
		if err != nil {
			lastErr = err
			continue
		}
		if peerID != "" && claims.PeerID != peerID {
			return false, nil
		}
		if h.Trust.IsRevokedPeer(claims.PeerID, claims.SubjectPubKey) {
			return false, nil
		}
		return true, nil
	}
	if lastErr == nil {
		lastErr = errors.New("pluginhost: no trusted roots")
	}
	return false, lastErr
}

func (h *LocalCoreHost) DialStream(ctx context.Context, peerID, protocolID, policy string) (uint64, error) {
	if err := h.checkEnabled(); err != nil {
		return 0, err
	}
	if err := h.check(CapNetDial, protocolID); err != nil {
		return 0, err
	}
	mux := h.Mux
	if h.MuxProvider != nil {
		mux = h.MuxProvider()
	}
	if mux == nil {
		return 0, errors.New("pluginhost: no transport mux configured")
	}
	stream, err := mux.OpenStream(ctx, peerID, protocolID)
	if err != nil {
		return 0, err
	}
	h.mu.Lock()
	handle := h.nextHandle
	h.nextHandle++
	h.streams[handle] = stream
	h.mu.Unlock()
	return handle, nil
}

func (h *LocalCoreHost) stream(handle uint64) (transport.Stream, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	s, ok := h.streams[handle]
	if !ok {
		return nil, fmt.Errorf("pluginhost: unknown stream handle %d", handle)
	}
	return s, nil
}

func (h *LocalCoreHost) StreamRead(ctx context.Context, handle uint64, p []byte) (int, error) {
	if err := h.checkEnabled(); err != nil {
		return 0, err
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	s, err := h.stream(handle)
	if err != nil {
		return 0, err
	}
	return s.Read(p)
}

func (h *LocalCoreHost) StreamWrite(ctx context.Context, handle uint64, p []byte) (int, error) {
	if err := h.checkEnabled(); err != nil {
		return 0, err
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	s, err := h.stream(handle)
	if err != nil {
		return 0, err
	}
	return s.Write(p)
}

func (h *LocalCoreHost) StreamClose(ctx context.Context, handle uint64) error {
	if err := h.checkEnabled(); err != nil {
		return err
	}
	h.mu.Lock()
	s, ok := h.streams[handle]
	if ok {
		delete(h.streams, handle)
	}
	h.mu.Unlock()
	if !ok {
		return fmt.Errorf("pluginhost: unknown stream handle %d", handle)
	}
	return s.Close()
}

func (h *LocalCoreHost) MailboxPut(ctx context.Context, envelopeJSON []byte) error {
	if err := h.checkEnabled(); err != nil {
		return err
	}
	var meta struct {
		ProtocolID string `json:"protocol_id"`
	}
	if err := json.Unmarshal(envelopeJSON, &meta); err != nil {
		return fmt.Errorf("pluginhost: invalid envelope JSON: %w", err)
	}
	if err := h.check(CapMailboxPut, meta.ProtocolID); err != nil {
		return err
	}
	if h.Mailbox == nil {
		return errors.New("pluginhost: no mailbox configured")
	}
	var env mailbox.BlindEnvelope
	if err := json.Unmarshal(envelopeJSON, &env); err != nil {
		return fmt.Errorf("pluginhost: invalid envelope: %w", err)
	}
	if env.ProtocolID == "" || env.ProtocolID != meta.ProtocolID {
		return fmt.Errorf("%w: envelope protocol mismatch", ErrCapabilityDenied)
	}
	// The sender key is the plugin publisher identity, never caller-supplied.
	env.SenderPubKey = append([]byte(nil), h.PublisherPub...)
	return h.Mailbox.PutEnvelope(ctx, env)
}

func (h *LocalCoreHost) MailboxPull(ctx context.Context, protocolID, cursor string, limit int) ([]byte, error) {
	if err := h.checkEnabled(); err != nil {
		return nil, err
	}
	if err := h.check(CapMailboxPull, protocolID); err != nil {
		return nil, err
	}
	if h.Mailbox == nil {
		return nil, errors.New("pluginhost: no mailbox configured")
	}
	if h.Identity == nil {
		return nil, errors.New("pluginhost: no node identity configured")
	}
	pub, err := h.Identity.PublicKey()
	if err != nil {
		return nil, err
	}
	envs, err := h.Mailbox.PullEnvelopes(ctx, protocolID, pub, cursor, limit)
	if err != nil {
		return nil, err
	}
	return json.Marshal(envs)
}

func (h *LocalCoreHost) kvKey(key string) string { return h.PluginID + ":" + key }

func (h *LocalCoreHost) checkKV(key string) error {
	if h.Guard == nil {
		return fmt.Errorf("%w: no capability guard configured", ErrCapabilityDenied)
	}
	if err := h.Guard.Authorize(h.PluginID, CapKVRW, h.kvKey(key)); err != nil {
		return err
	}
	return nil
}

func (h *LocalCoreHost) KVGet(ctx context.Context, key string) ([]byte, bool, error) {
	if err := h.checkEnabled(); err != nil {
		return nil, false, err
	}
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}
	if err := h.checkKV(key); err != nil {
		return nil, false, err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	val, ok := h.kv[h.kvKey(key)]
	return append([]byte(nil), val...), ok, nil
}

// KVPut stores value under the plugin-prefixed key. Charge accounting:
// the guard's numeric-quota usage grows by positive deltas and is never
// refunded by KVDelete, while the host-level kvUsed tracks the current
// stored size. Both reset when the host is replaced (restart or
// stop/start); see LocalCoreHost.
func (h *LocalCoreHost) KVPut(ctx context.Context, key string, value []byte) error {
	if err := h.checkEnabled(); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := h.checkKV(key); err != nil {
		return err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	internal := h.kvKey(key)
	old := int64(len(h.kv[internal]))
	delta := int64(len(value)) - old
	if h.KVQuotaBytes > 0 && h.kvUsed+delta > h.KVQuotaBytes {
		return fmt.Errorf("%w: plugin KV quota %d exceeded", ErrQuotaDenied, h.KVQuotaBytes)
	}
	// SALP-M3: charge the granted numeric quota independently of the
	// host-level KVQuotaBytes, so quota-only grants enforce their cap.
	if h.Guard != nil && delta > 0 {
		if err := h.Guard.Consume(h.PluginID, CapKVRW, delta); err != nil {
			return err
		}
	}
	h.kv[internal] = append([]byte(nil), value...)
	h.kvUsed += delta
	return nil
}

func (h *LocalCoreHost) KVDelete(ctx context.Context, key string) error {
	if err := h.checkEnabled(); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := h.checkKV(key); err != nil {
		return err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	internal := h.kvKey(key)
	if old, ok := h.kv[internal]; ok {
		h.kvUsed -= int64(len(old))
		delete(h.kv, internal)
	}
	return nil
}

func (h *LocalCoreHost) UIRespond(ctx context.Context, requestID uint32, status int, body []byte) error {
	if err := h.checkEnabled(); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if h.Guard != nil {
		// SALP-L35: ui:mount authorizes through the M15 segment-boundary
		// syntax on the canonical "/ui" resource instead of a literal "*";
		// the wiring layer additionally authorizes the recorded request
		// scope and enforces request ownership.
		if err := h.Guard.Authorize(h.PluginID, CapUIMount, "/ui"); err != nil {
			return err
		}
	}
	if h.UIRespondFunc == nil {
		return errors.New("pluginhost: no UI responder configured")
	}
	return h.UIRespondFunc(ctx, requestID, h.PluginID, status, body)
}
