package pluginhost

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"google.golang.org/protobuf/encoding/protojson"

	"github.com/w3743/salp/pkg/identity"
	"github.com/w3743/salp/pkg/mailbox"
	"github.com/w3743/salp/pkg/pluginhost/pb"
	"github.com/w3743/salp/pkg/pluginhost/wasm"
	"github.com/w3743/salp/pkg/transport"
)

// Manager owns plugin installation records, trust verification, capability
// grants and runtime lifecycle.
type Manager struct {
	mu      sync.RWMutex
	dir     string
	trust   *identity.TrustStore
	guard   *CapabilityGuard
	builtin *BuiltinRuntime
	wasm    *wasm.Engine
	records map[string]*pb.PluginRecord
	started map[string]bool
	// pluginHosts holds the LocalCoreHost created for each started WASM
	// plugin; dropped on stop, disable, removal and purge so the guard
	// wiring (SALP-M16 item 2) tracks the live host lifecycle.
	pluginHosts map[string]*LocalCoreHost
	ipc         *IPCRuntime

	hostIdentity   *identity.NodeIdentity
	hostMux        transport.StreamMux
	hostMailbox    *mailbox.Store
	hostUI         func(ctx context.Context, requestID uint32, pluginID string, status int, body []byte) error
	protocolOwners map[string]string
	// casStore is the content-addressed write seam (SALP-I12).
	casStore CASStore
	// uiRequests maps an in-flight UI request to the plugin it was issued
	// to, so a plugin cannot answer another plugin's request (SALP-L35).
	uiRequests map[uint32]uiRequestRecord
}

// uiRequestRecord is the wiring-layer record of an issued UI request.
type uiRequestRecord struct {
	pluginID string
	scope    string
}

// UIResponseBodyMax caps a single UI response body independently of the
// 16 MiB host read limit (SALP-L35 item 3).
const UIResponseBodyMax = 4 << 20

// RecordUIRequest registers an issued UI request with its plugin and the
// scope the response must satisfy under the M15 grant syntax (SALP-L35).
func (m *Manager) RecordUIRequest(pluginID string, requestID uint32, scope string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.uiRequests == nil {
		m.uiRequests = make(map[uint32]uiRequestRecord)
	}
	m.uiRequests[requestID] = uiRequestRecord{pluginID: pluginID, scope: scope}
	return nil
}

// serveUIRequest is the wiring-layer responder gate: unknown requests,
// foreign plugins, scope-denied targets and oversized bodies are refused.
func (m *Manager) serveUIRequest(ctx context.Context, requestID uint32, pluginID string, status int, body []byte, ui func(ctx context.Context, requestID uint32, pluginID string, status int, body []byte) error) error {
	m.mu.RLock()
	rec, ok := m.uiRequests[requestID]
	m.mu.RUnlock()
	if !ok {
		return fmt.Errorf("pluginhost: ui request %d was not issued", requestID)
	}
	if rec.pluginID != pluginID {
		return fmt.Errorf("pluginhost: ui request %d belongs to %s", requestID, rec.pluginID)
	}
	if err := m.guard.Authorize(pluginID, CapUIMount, rec.scope); err != nil {
		return err
	}
	if len(body) > UIResponseBodyMax {
		return fmt.Errorf("pluginhost: ui response body %d exceeds cap %d", len(body), UIResponseBodyMax)
	}
	return ui(ctx, requestID, pluginID, status, body)
}

// ConfigureRuntime installs the node identity, transport, mailbox and UI
// responder exposed to sandboxed plugins through CoreHost. Switching the mux
// moves already-started builtin plugin protocols to the new transport so a
// plugin started before the node joins a private network immediately becomes
// reachable without being restarted.
func (m *Manager) ConfigureRuntime(ident *identity.NodeIdentity, mux transport.StreamMux, mb *mailbox.Store, ui func(ctx context.Context, requestID uint32, pluginID string, status int, body []byte) error) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.hostMux == mux {
		m.hostIdentity = ident
		m.hostMailbox = mb
		m.hostUI = ui
		return nil
	}

	type protocolRegistration struct {
		id      string
		handler transport.StreamHandler
	}
	owners := make(map[string]string)
	var pending []protocolRegistration
	if mux != nil {
		for pluginID := range m.started {
			rec, ok := m.records[pluginID]
			if !ok || rec == nil || rec.Manifest == nil || rec.RuntimeType != pb.RuntimeType_RUNTIME_BUILTIN {
				continue
			}
			for _, protoID := range rec.Manifest.GetProtocolIds() {
				if err := EnforceNamespace(rec.TrustTier, rec.Manifest.GetPublisherPubkey(), protoID); err != nil {
					return err
				}
				if owner, exists := owners[protoID]; exists {
					if owner == pluginID {
						continue
					}
					return fmt.Errorf("%w: protocol %q already owned by %q", ErrNamespaceViolation, protoID, owner)
				}
				owners[protoID] = pluginID
				pending = append(pending, protocolRegistration{protoID, m.builtinProtocolHandler(pluginID)})
			}
		}
		registered := make([]string, 0, len(pending))
		for _, registration := range pending {
			if err := mux.RegisterProtocol(registration.id, registration.handler); err != nil {
				for _, protoID := range registered {
					mux.UnregisterProtocol(protoID)
				}
				return err
			}
			registered = append(registered, registration.id)
		}
	}

	if m.hostMux != nil {
		for protoID := range m.protocolOwners {
			m.hostMux.UnregisterProtocol(protoID)
		}
	}
	m.hostMux = mux
	m.protocolOwners = owners
	m.hostIdentity = ident
	m.hostMailbox = mb
	m.hostUI = ui
	return nil
}

// currentMux returns the transport currently exposed to plugins. It is read
// dynamically by LocalCoreHost so sandboxed plugins that captured the host
// before a private-network join open streams on the active transport.
func (m *Manager) currentMux() transport.StreamMux {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.hostMux
}

func (m *Manager) loadRecords() error {
	if m.dir == "" {
		return nil
	}
	path := filepath.Join(m.dir, "records.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	var frames []json.RawMessage
	if err := json.Unmarshal(raw, &frames); err != nil {
		return fmt.Errorf("pluginhost: decode records: %w", err)
	}
	for _, frame := range frames {
		rec := &pb.PluginRecord{}
		if err := protojson.Unmarshal(frame, rec); err != nil || rec.GetPluginId() == "" {
			continue
		}
		m.records[rec.GetPluginId()] = rec
		_ = m.guard.Grant(rec.GetPluginId(), rec.GetGrantedCapabilities())
	}
	return nil
}

// persistLocked writes the installed plugin records atomically. Callers must
// hold m.mu.
func (m *Manager) persistLocked() error {
	if m.dir == "" {
		return nil
	}
	frames := make([]json.RawMessage, 0, len(m.records))
	for _, rec := range m.records {
		raw, err := protojson.Marshal(rec)
		if err != nil {
			return err
		}
		frames = append(frames, raw)
	}
	data, err := json.Marshal(frames)
	if err != nil {
		return err
	}
	path := filepath.Join(m.dir, "records.json")
	tmp, err := os.CreateTemp(m.dir, ".records-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		_ = tmp.Close()
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpName, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// startBuiltin installs protocol handlers and records the running state in
// one critical section so ConfigureRuntime cannot migrate a partial start.
func (m *Manager) startBuiltin(pluginID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, ok := m.records[pluginID]
	mux := m.hostMux
	if !ok || rec == nil || rec.Manifest == nil {
		return fmt.Errorf("pluginhost: builtin plugin %q no longer installed", pluginID)
	}
	if m.started[pluginID] {
		return nil
	}
	if mux == nil {
		m.started[pluginID] = true
		return nil
	}
	var registered []string
	rollback := func() {
		for _, protoID := range registered {
			mux.UnregisterProtocol(protoID)
			delete(m.protocolOwners, protoID)
		}
	}
	for _, protoID := range rec.Manifest.GetProtocolIds() {
		if err := EnforceNamespace(rec.TrustTier, rec.Manifest.GetPublisherPubkey(), protoID); err != nil {
			rollback()
			return err
		}
		owner := m.protocolOwners[protoID]
		if owner == pluginID {
			continue
		}
		if owner != "" {
			rollback()
			return fmt.Errorf("%w: protocol %q already owned by %q", ErrNamespaceViolation, protoID, owner)
		}
		// SALP-I12: a plugin protocol registration is a listen surface; the
		// net:listen grant must cover the protocol id.
		if err := m.guard.Authorize(pluginID, CapNetListen, protoID); err != nil {
			rollback()
			return err
		}
		if err := mux.RegisterProtocol(protoID, m.builtinProtocolHandler(pluginID)); err != nil {
			rollback()
			return err
		}
		m.protocolOwners[protoID] = pluginID
		registered = append(registered, protoID)
	}
	m.started[pluginID] = true
	return nil
}

// builtinProtocolHandler bridges an inbound transport stream to the builtin
// plugin's Serve loop through an in-memory pipe.
func (m *Manager) builtinProtocolHandler(pluginID string) transport.StreamHandler {
	pid := pluginID
	return func(streamCtx context.Context, stream transport.Stream) error {
		// SALP-M14 item 4: carry the peer identity into the plugin's Serve
		// context so builtin plugins can apply per-peer policy.
		streamCtx = context.WithValue(streamCtx, builtinPeerIDKey{}, stream.PeerID())
		conn, err := m.builtin.OpenStream(streamCtx, pid)
		if err != nil {
			return err
		}
		defer conn.Close()
		defer stream.Close()
		errCh := make(chan error, 2)
		go func() {
			_, err := io.Copy(conn, stream)
			if cw, ok := conn.(interface{ CloseWrite() error }); ok {
				_ = cw.CloseWrite()
			} else {
				_ = conn.Close()
			}
			errCh <- err
		}()
		go func() {
			_, err := io.Copy(stream, conn)
			_ = stream.Close()
			errCh <- err
		}()
		first := <-errCh
		_ = conn.Close()
		_ = stream.Close()
		<-errCh
		if first != nil && !errors.Is(first, io.EOF) && !errors.Is(first, net.ErrClosed) {
			return first
		}
		return nil
	}
}

func (m *Manager) unregisterPluginProtocols(pluginID string) {
	m.mu.Lock()
	var owned []string
	for protoID, owner := range m.protocolOwners {
		if owner == pluginID {
			owned = append(owned, protoID)
			delete(m.protocolOwners, protoID)
		}
	}
	mux := m.hostMux
	m.mu.Unlock()
	if mux != nil {
		for _, protoID := range owned {
			mux.UnregisterProtocol(protoID)
		}
	}
}

// NewManager creates a plugin manager. dir is used to store installed plugin
// artifacts and records; an empty dir keeps records in memory only.
func NewManager(dir string, trust *identity.TrustStore) (*Manager, error) {
	if trust == nil {
		return nil, errors.New("pluginhost: nil trust store")
	}
	if dir != "" {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, err
		}
	}
	eng, err := wasm.NewEngine(wasm.Config{})
	if err != nil {
		return nil, err
	}
	m := &Manager{
		dir:            dir,
		trust:          trust,
		guard:          NewCapabilityGuard(),
		builtin:        NewBuiltinRuntime(),
		wasm:           eng,
		records:        make(map[string]*pb.PluginRecord),
		started:        make(map[string]bool),
		pluginHosts:    make(map[string]*LocalCoreHost),
		ipc:            NewIPCRuntime(),
		uiRequests:     make(map[uint32]uiRequestRecord),
		protocolOwners: make(map[string]string),
	}
	if err := m.loadRecords(); err != nil {
		return nil, err
	}
	return m, nil
}

// Builtin returns the builtin runtime for static official plugins.
func (m *Manager) Builtin() *BuiltinRuntime { return m.builtin }

// RegisterBuiltin statically registers an official in-process plugin and
// records it as an installed official plugin. It is used by the single-file
// desktop build, where official plugins are compiled into the executable.
func (m *Manager) RegisterBuiltin(p BuiltinPlugin) error {
	if err := m.builtin.Register(p); err != nil {
		return err
	}
	manifest := p.Manifest()
	for _, protoID := range manifest.GetProtocolIds() {
		if err := EnforceNamespace(pb.TrustTier_TRUST_TIER_OFFICIAL, manifest.GetPublisherPubkey(), protoID); err != nil {
			return err
		}
	}
	caps := make([]*pb.Capability, 0, len(manifest.GetCapabilities()))
	for _, c := range manifest.GetCapabilities() {
		caps = append(caps, &pb.Capability{Type: c.GetType(), Scope: c.GetScope()})
	}
	if err := m.guard.Grant(manifest.GetPluginId(), caps); err != nil {
		return err
	}
	rec := &pb.PluginRecord{
		PluginId:            manifest.GetPluginId(),
		Version:             manifest.GetVersion(),
		TrustTier:           pb.TrustTier_TRUST_TIER_OFFICIAL,
		RuntimeType:         pb.RuntimeType_RUNTIME_BUILTIN,
		GrantedCapabilities: caps,
		Enabled:             true,
		Manifest:            manifest,
	}
	m.mu.Lock()
	m.records[manifest.GetPluginId()] = rec
	err := m.persistLocked()
	m.mu.Unlock()
	return err
}

// Guard returns the capability guard.
func (m *Manager) Guard() *CapabilityGuard { return m.guard }

// Trust returns the trust store.
func (m *Manager) Trust() *identity.TrustStore { return m.trust }

// WASM returns the WASM sandbox engine.
func (m *Manager) WASM() *wasm.Engine { return m.wasm }

// IPC returns the IPC runtime.
func (m *Manager) IPC() *IPCRuntime { return m.ipc }

// InstallPlugin verifies pkgPath, records the plugin and grants capabilities.
// pkgPath may be a plugin directory containing manifest.json and an artifact
// (.wasm/.bin/.exe), or a JSON manifest file with an artifact alongside it.
func (m *Manager) InstallPlugin(ctx context.Context, pkgPath string, grantedCaps []pb.Capability) (*pb.PluginRecord, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	manifest, artifactPath, err := loadPluginPackage(pkgPath)
	if err != nil {
		return nil, err
	}
	tier, err := VerifyPluginPackage(manifest, artifactPath, m.trust)
	if err != nil {
		return nil, err
	}
	for _, protoID := range manifest.GetProtocolIds() {
		if err := EnforceNamespace(tier, manifest.GetPublisherPubkey(), protoID); err != nil {
			return nil, err
		}
	}
	// Persist artifact into the manager directory if configured.
	storedPath := artifactPath
	if m.dir != "" && artifactPath != "" {
		raw, err := os.ReadFile(artifactPath)
		if err != nil {
			return nil, err
		}
		dest := filepath.Join(m.dir, "artifacts", manifest.GetPluginId()+"-"+manifest.GetVersion())
		if err := os.MkdirAll(dest, 0o700); err != nil {
			return nil, err
		}
		name := filepath.Base(artifactPath)
		dst := filepath.Join(dest, name)
		if err := os.WriteFile(dst, raw, 0o600); err != nil {
			return nil, err
		}
		storedPath = dst
	}
	caps := make([]*pb.Capability, 0, len(grantedCaps))
	for i := range grantedCaps {
		caps = append(caps, &pb.Capability{Type: grantedCaps[i].GetType(), Scope: grantedCaps[i].GetScope()})
	}
	if err := m.guard.Grant(manifest.GetPluginId(), caps); err != nil {
		return nil, err
	}
	rec := &pb.PluginRecord{
		PluginId:            manifest.GetPluginId(),
		Version:             manifest.GetVersion(),
		TrustTier:           tier,
		RuntimeType:         manifest.GetRuntimeType(),
		ArtifactPath:        storedPath,
		ArtifactSha256:      manifest.GetArtifactSha256(),
		GrantedCapabilities: caps,
		Enabled:             true,
		Manifest:            manifest,
	}
	m.mu.Lock()
	m.records[manifest.GetPluginId()] = rec
	err = m.persistLocked()
	m.mu.Unlock()
	if err != nil {
		return nil, err
	}
	return rec, nil
}

// StartPlugin starts an installed plugin.
func (m *Manager) StartPlugin(ctx context.Context, pluginID string) error {
	m.mu.RLock()
	rec, ok := m.records[pluginID]
	m.mu.RUnlock()
	if !ok {
		return fmt.Errorf("pluginhost: plugin %q not installed", pluginID)
	}
	if !rec.Enabled {
		return fmt.Errorf("pluginhost: plugin %q disabled", pluginID)
	}
	if err := CheckRevocation(rec.Manifest, m.trust); err != nil {
		return err
	}
	m.mu.RLock()
	already := m.started[pluginID]
	m.mu.RUnlock()
	if already {
		return nil
	}
	var wasmHost *LocalCoreHost
	switch rec.RuntimeType {
	case pb.RuntimeType_RUNTIME_BUILTIN:
		if _, ok := m.builtin.Manifest(pluginID); !ok {
			return fmt.Errorf("pluginhost: builtin plugin %q not registered in this binary", pluginID)
		}
		return m.startBuiltin(pluginID)
	case pb.RuntimeType_RUNTIME_WASM_SANDBOX:
		raw, err := os.ReadFile(rec.ArtifactPath)
		if err != nil {
			return err
		}
		if rec.Manifest != nil && rec.Manifest.GetArtifactSha256() != "" {
			sum := sha256.Sum256(raw)
			if hex.EncodeToString(sum[:]) != strings.ToLower(rec.Manifest.GetArtifactSha256()) {
				return ErrArtifactMismatch
			}
		}
		if err := m.wasm.Validate(raw); err != nil {
			return err
		}
		m.mu.RLock()
		host := NewLocalCoreHost(pluginID, rec.TrustTier, rec.Manifest.GetPublisherPubkey(), m.guard)
		host.Identity = m.hostIdentity
		host.Mux = m.hostMux
		host.MuxProvider = m.currentMux
		host.Mailbox = m.hostMailbox
		// SALP-M16 item 2: guard-layer Enabled fallback — every host entry
		// dispatch consults the live record state.
		host.EnabledFunc = m.pluginEnabled(pluginID)
		if m.hostUI != nil {
			host.UIRespondFunc = func(ctx context.Context, requestID uint32, pluginID string, status int, body []byte) error {
				return m.serveUIRequest(ctx, requestID, pluginID, status, body, m.hostUI)
			}
		}
		// SALP-M3: host-level KV quota priority = granted numeric scope >
		// engine config (default 1MiB) > unlimited (explicitly documented).
		if host.KVQuotaBytes == 0 {
			if q := m.guard.NumericQuota(pluginID, CapKVRW); q > 0 {
				host.KVQuotaBytes = q
			} else {
				host.KVQuotaBytes = m.wasm.Config().KVQuotaBytes
			}
		}
		m.mu.RUnlock()
		if err := m.wasm.Instantiate(ctx, pluginID, raw, host); err != nil {
			return err
		}
		wasmHost = host
	case pb.RuntimeType_RUNTIME_NATIVE_IPC:
		if rec.TrustTier != pb.TrustTier_TRUST_TIER_OFFICIAL {
			return fmt.Errorf("%w: native IPC plugins require official tier", ErrCapabilityDenied)
		}
	default:
		return fmt.Errorf("pluginhost: unsupported runtime type %v", rec.RuntimeType)
	}
	m.mu.Lock()
	m.started[pluginID] = true
	if wasmHost != nil {
		m.pluginHosts[pluginID] = wasmHost
	}
	m.mu.Unlock()
	return nil
}

// StopPlugin stops a running plugin and revokes its runtime handles.
func (m *Manager) StopPlugin(ctx context.Context, pluginID string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	m.mu.Lock()
	if _, ok := m.records[pluginID]; !ok {
		m.mu.Unlock()
		return fmt.Errorf("pluginhost: plugin %q not installed", pluginID)
	}
	delete(m.started, pluginID)
	delete(m.pluginHosts, pluginID)
	m.mu.Unlock()
	m.unregisterPluginProtocols(pluginID)
	_ = m.builtin.ClosePlugin(pluginID)
	_ = m.wasm.ClosePlugin(pluginID)
	return nil
}

// CASStore is the content-addressed write seam a plugin CASPut flows through;
// updater.ChunkStore satisfies it (SALP-I12 cas:rw enforcement).
type CASStore interface {
	Put(data []byte) (string, error)
}

// SetCASStore installs the content-addressed store used by CASPut.
func (m *Manager) SetCASStore(cs CASStore) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.casStore = cs
}

// CASPut stores data through the installed CAS store after enforcing the
// plugin's cas:rw grant over the content (SALP-I12) and the plugin's
// enabled state (REPORT-4 F4 dormant arming: the M16 equivalent for the
// CAS path, which never flows through LocalCoreHost).
func (m *Manager) CASPut(pluginID string, data []byte) (string, error) {
	m.mu.RLock()
	cs := m.casStore
	rec, installed := m.records[pluginID]
	m.mu.RUnlock()
	if installed && !rec.Enabled {
		return "", fmt.Errorf("pluginhost: plugin %q disabled", pluginID)
	}
	if cs == nil {
		return "", errors.New("pluginhost: no CAS store configured")
	}
	sum := sha256.Sum256(data)
	if err := m.guard.Authorize(pluginID, CapCASRW, strings.ToLower(hex.EncodeToString(sum[:]))); err != nil {
		return "", err
	}
	return cs.Put(data)
}

// RevokeAndPurge stops and removes any plugin whose artifact hash matches
// targetHash (case-insensitive), and records the hash in the trust store.
func (m *Manager) RevokeAndPurge(ctx context.Context, targetHash string) error {
	targetHash = strings.ToLower(strings.TrimSpace(targetHash))
	if targetHash == "" {
		return errors.New("pluginhost: empty target hash")
	}
	m.trust.RevokeHash(targetHash)
	m.mu.Lock()
	var victims []*pb.PluginRecord
	for id, rec := range m.records {
		if strings.EqualFold(rec.ArtifactSha256, targetHash) {
			victims = append(victims, rec)
			delete(m.records, id)
			delete(m.started, id)
			delete(m.pluginHosts, id)
		}
	}
	perr := m.persistLocked()
	m.mu.Unlock()
	if perr != nil {
		return perr
	}
	for _, rec := range victims {
		m.guard.Revoke(rec.PluginId)
		m.unregisterPluginProtocols(rec.PluginId)
		_ = m.builtin.ClosePlugin(rec.PluginId)
		_ = m.wasm.ClosePlugin(rec.PluginId)
		if rec.ArtifactPath != "" {
			_ = os.Remove(rec.ArtifactPath)
		}
	}
	return ctx.Err()
}

// PurgeRevoked stops and removes every installed plugin whose artifact hash or
// publisher key is now revoked in the trust store. It is called after an
// official index update applies new emergency revocations.
func (m *Manager) PurgeRevoked(ctx context.Context) error {
	m.mu.Lock()
	var victims []*pb.PluginRecord
	for id, rec := range m.records {
		if rec.Manifest == nil {
			continue
		}
		if m.trust.CheckRevocation(rec.ArtifactSha256, rec.Manifest.GetPublisherPubkey()) != nil {
			victims = append(victims, rec)
			delete(m.records, id)
			delete(m.started, id)
			delete(m.pluginHosts, id)
		}
	}
	perr := m.persistLocked()
	m.mu.Unlock()
	if perr != nil {
		return perr
	}
	for _, rec := range victims {
		m.guard.Revoke(rec.PluginId)
		m.unregisterPluginProtocols(rec.PluginId)
		_ = m.builtin.ClosePlugin(rec.PluginId)
		_ = m.wasm.ClosePlugin(rec.PluginId)
		if rec.ArtifactPath != "" {
			_ = os.Remove(rec.ArtifactPath)
		}
	}
	return ctx.Err()
}

// List returns snapshots of all installed plugin records.
func (m *Manager) List() []*pb.PluginRecord {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]*pb.PluginRecord, 0, len(m.records))
	for _, rec := range m.records {
		out = append(out, rec)
	}
	return out
}

// Get returns one installed plugin record.
func (m *Manager) Get(pluginID string) (*pb.PluginRecord, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	rec, ok := m.records[pluginID]
	return rec, ok
}

// pluginEnabled returns a callback reporting the live enabled state of
// pluginID. LocalCoreHost consults it at every entry dispatch so a disabled
// plugin is refused even inside the race window before its runtime teardown
// completes (SALP-M16 item 2). A missing record reads as disabled.
func (m *Manager) pluginEnabled(pluginID string) func() bool {
	return func() bool {
		m.mu.RLock()
		defer m.mu.RUnlock()
		rec, ok := m.records[pluginID]
		return ok && rec.Enabled
	}
}

// GuardIPCHandler wraps a native IPC handler with the plugin's enabled gate
// (REPORT-4 F5 dormant arming per DORMANT-POLICY "arm before wire").
// Native IPC plugins never flow through LocalCoreHost, so the M16
// guard-layer fallback has no seam there; StartPlugin already refuses
// disabled records, and wiring this wrapper extends the same semantics to
// per-connection dispatch: connections are refused while the plugin is
// disabled.
func (m *Manager) GuardIPCHandler(pluginID string, handler IPCHandler) IPCHandler {
	return func(ctx context.Context, conn net.Conn) error {
		if !m.pluginEnabled(pluginID)() {
			return fmt.Errorf("pluginhost: plugin %q disabled", pluginID)
		}
		return handler(ctx, conn)
	}
}

// EnablePlugin marks a plugin enabled or disabled. Disabling immediately
// unregisters the plugin's active protocol handlers from the host mux.
func (m *Manager) EnablePlugin(pluginID string, enabled bool) error {
	m.mu.Lock()
	rec, ok := m.records[pluginID]
	if !ok {
		m.mu.Unlock()
		return fmt.Errorf("pluginhost: plugin %q not installed", pluginID)
	}
	rec.Enabled = enabled
	if !enabled {
		delete(m.started, pluginID)
		delete(m.pluginHosts, pluginID)
	}
	err := m.persistLocked()
	m.mu.Unlock()
	if err != nil {
		return err
	}
	if !enabled {
		m.unregisterPluginProtocols(pluginID)
		// SALP-M16: disable is stop — close the runtimes too, otherwise
		// active streams and wasm instances outlive the disabled state.
		_ = m.builtin.ClosePlugin(pluginID)
		_ = m.wasm.ClosePlugin(pluginID)
	}
	return nil
}

// RemovePlugin stops and deletes an installed plugin and revokes its grants.
func (m *Manager) RemovePlugin(ctx context.Context, pluginID string) error {
	m.mu.Lock()
	rec, ok := m.records[pluginID]
	if !ok {
		m.mu.Unlock()
		return fmt.Errorf("pluginhost: plugin %q not installed", pluginID)
	}
	delete(m.records, pluginID)
	delete(m.started, pluginID)
	delete(m.pluginHosts, pluginID)
	perr := m.persistLocked()
	m.mu.Unlock()
	if perr != nil {
		return perr
	}
	m.guard.Revoke(pluginID)
	m.unregisterPluginProtocols(pluginID)
	_ = m.builtin.ClosePlugin(pluginID)
	_ = m.wasm.ClosePlugin(pluginID)
	if rec.ArtifactPath != "" {
		_ = os.Remove(rec.ArtifactPath)
	}
	return ctx.Err()
}

func loadPluginPackage(pkgPath string) (*pb.PluginManifest, string, error) {
	info, err := os.Stat(pkgPath)
	if err != nil {
		return nil, "", err
	}
	manifestPath := pkgPath
	artifactDir := filepath.Dir(pkgPath)
	if info.IsDir() {
		manifestPath = filepath.Join(pkgPath, "manifest.json")
		artifactDir = pkgPath
	}
	raw, err := os.ReadFile(manifestPath)
	if err != nil {
		return nil, "", fmt.Errorf("pluginhost: read manifest: %w", err)
	}
	manifest, err := UnmarshalManifestJSON(raw)
	if err != nil {
		return nil, "", err
	}
	artifactPath := ""
	entries, _ := os.ReadDir(artifactDir)
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		lower := strings.ToLower(e.Name())
		if strings.HasSuffix(lower, ".wasm") || strings.HasSuffix(lower, ".bin") || strings.HasSuffix(lower, ".exe") {
			artifactPath = filepath.Join(artifactDir, e.Name())
			break
		}
	}
	if artifactPath == "" && manifest.GetRuntimeType() == pb.RuntimeType_RUNTIME_BUILTIN {
		// Builtins have no external artifact.
	}
	if artifactPath == "" && manifest.GetArtifactSha256() != "" && manifest.GetRuntimeType() != pb.RuntimeType_RUNTIME_BUILTIN {
		return nil, "", fmt.Errorf("%w: artifact file not found in %s", ErrArtifactMismatch, artifactDir)
	}
	return manifest, artifactPath, nil
}
