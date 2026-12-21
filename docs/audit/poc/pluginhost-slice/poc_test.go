//go:build auditpoc

// Package pluginhostslice contains PoCs for the plugin-host audit slice:
// WASM/builtin/IPC runtimes, CapabilityGuard, distribution pipeline,
// community guard, revocation, plugin slots and the fallback client.
package pluginhostslice

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/w3743/salp/pkg/identity"
	"github.com/w3743/salp/pkg/mailbox"
	"github.com/w3743/salp/pkg/pluginhost"
	"github.com/w3743/salp/pkg/pluginhost/pb"
	"github.com/w3743/salp/pkg/pluginhost/wasm"
	"github.com/w3743/salp/pkg/transport"
	"github.com/w3743/salp/pkg/updater"

	"github.com/metacubex/wazero"
	"google.golang.org/protobuf/encoding/protojson"
)

// ---------------------------------------------------------------------------
// PH-1: WASM execution timeout is not enforced (engine lacks
// WithCloseOnContextDone), so a pure-compute infinite loop inside an export
// blocks the caller forever despite Config.Timeout.
// ---------------------------------------------------------------------------

// spinWasm exports memory + salp_on_http_request(i32*7)->() running a
// ~1.7e10-iteration nested countdown loop (256 x 2^26): several seconds, so
// a 300ms timeout would have to interrupt it; finite so the test binary can
// finish. A truly infinite loop additionally freezes Go GC stop-the-world
// (wazero RATIONALE.md: generated code is unsafe for async preemption),
// observed empirically as a process-wide hang on the next large allocation.
var spinWasm = []byte{
	0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
	// type section: (i32,i32,i32,i32,i32,i32,i32)->()
	0x01, 0x0b, 0x01, 0x60, 0x07, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 0x00,
	// function section: func 0 of type 0
	0x03, 0x02, 0x01, 0x00,
	// memory section: 1 memory, min 1 page
	0x05, 0x03, 0x01, 0x00, 0x01,
	// export section: "salp_on_http_request" -> func 0
	0x07, 0x18, 0x01, 0x14,
	0x73, 0x61, 0x6c, 0x70, 0x5f, 0x6f, 0x6e, 0x5f, 0x68, 0x74,
	0x74, 0x70, 0x5f, 0x72, 0x65, 0x71, 0x75, 0x65, 0x73, 0x74,
	0x00, 0x00,
	// code section: two i32 locals; outer loop 256 x inner loop 2^24.
	0x0a, 0x2a, 0x01, 0x28,
	0x01, 0x02, 0x7f, // locals: 1 group of 2 x i32
	0x41, 0x80, 0x02, // i32.const 256
	0x21, 0x01, //         local.set 1
	0x03, 0x40, // loop (outer)
	0x41, 0x80, 0x80, 0x80, 0x20, // i32.const 67108864
	0x21, 0x00, //                           local.set 0
	0x03, 0x40, // loop (inner)
	0x20, 0x00, //   local.get 0
	0x41, 0x01, //   i32.const 1
	0x6b,       //         i32.sub
	0x22, 0x00, //   local.tee 0
	0x0d, 0x00, //   br_if 0
	0x0b,       //         end inner
	0x20, 0x01, // local.get 1
	0x41, 0x01, // i32.const 1
	0x6b,       //         i32.sub
	0x22, 0x01, //   local.tee 1
	0x0d, 0x00, //   br_if 0
	0x0b, //         end outer
	0x0b, // end func
}

type stubHost struct{}

func (stubHost) SelfIdentity(context.Context) (string, []byte, error) { return "", nil, nil }
func (stubHost) VerifyPeer(context.Context, string, []byte) (bool, error) {
	return true, nil
}
func (stubHost) DialStream(context.Context, string, string, string) (uint64, error) {
	return 0, nil
}
func (stubHost) StreamRead(context.Context, uint64, []byte) (int, error) { return 0, nil }
func (stubHost) StreamWrite(context.Context, uint64, []byte) (int, error) {
	return 0, nil
}
func (stubHost) StreamClose(context.Context, uint64) error { return nil }
func (stubHost) MailboxPut(context.Context, []byte) error  { return nil }
func (stubHost) MailboxPull(context.Context, string, string, int) ([]byte, error) {
	return nil, nil
}
func (stubHost) KVGet(context.Context, string) ([]byte, bool, error)  { return nil, false, nil }
func (stubHost) KVPut(context.Context, string, []byte) error          { return nil }
func (stubHost) KVDelete(context.Context, string) error               { return nil }
func (stubHost) UIRespond(context.Context, uint32, int, []byte) error { return nil }

func TestInfiniteLoopBeatsExecutionTimeout(t *testing.T) {
	ctx := context.Background()
	eng, err := wasm.NewEngine(wasm.Config{Timeout: 300 * time.Millisecond, MaxMemoryPages: 16})
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close(ctx)
	if err := eng.Instantiate(ctx, "spinner", spinWasm, stubHost{}); err != nil {
		t.Fatalf("instantiate: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- eng.DispatchHTTP(ctx, "spinner", 1, "GET", "/", []byte("hi")) }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("infinite loop returned nil error")
		}
		t.Logf("BUG NOT REPRODUCED: cfg.Timeout interrupted the loop: %v", err)
	case <-time.After(3 * time.Second):
		t.Logf("CONFIRMED: cfg.Timeout=300ms did not interrupt the infinite loop; " +
			"DispatchHTTP still blocked after 3s (engine lacks WithCloseOnContextDone)")
	}
}

// Control: the same loop IS interrupted when the runtime is configured with
// WithCloseOnContextDone(true), proving the engine option exists and is merely
// omitted by wasm.NewEngine.
func TestCloseOnContextDoneControlInterruptsLoop(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	rt := wazero.NewRuntimeWithConfig(ctx,
		wazero.NewRuntimeConfig().WithCloseOnContextDone(true).WithMemoryLimitPages(16))
	defer rt.Close(context.Background())
	mod, err := rt.InstantiateModule(ctx, mustCompile(ctx, rt, spinWasm),
		wazero.NewModuleConfig().WithName("ctrl"))
	if err != nil {
		t.Fatal(err)
	}
	callCtx, callCancel := context.WithTimeout(ctx, 300*time.Millisecond)
	defer callCancel()
	done := make(chan error, 1)
	go func() {
		_, err := mod.ExportedFunction("salp_on_http_request").Call(callCtx,
			1, 1024, 3, 1027, 3, 1030, 2)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("expected loop interruption error, got nil")
		}
		t.Logf("control: loop interrupted by ctx deadline: %v", err)
	case <-time.After(3 * time.Second):
		t.Fatal("control unexpectedly hung too")
	}
}

func mustCompile(ctx context.Context, rt wazero.Runtime, wasmBytes []byte) wazero.CompiledModule {
	c, err := rt.CompileModule(ctx, wasmBytes)
	if err != nil {
		panic(err)
	}
	return c
}

// ---------------------------------------------------------------------------
// PH-2: CapabilityGuard scope prefix matching has no segment boundary:
// scope "/salp/official/im" also authorizes "/salp/official/immutable/1.0".
// ---------------------------------------------------------------------------

func TestSiblingScopePrefixConfusion(t *testing.T) {
	g := pluginhost.NewCapabilityGuard()
	if err := g.Grant("p", []*pb.Capability{
		{Type: pluginhost.CapNetDial, Scope: "/salp/official/im"},
	}); err != nil {
		t.Fatal(err)
	}
	// Sibling protocol family, same prefix string, different path segment.
	if err := g.CheckProtocol("p", pb.TrustTier_TRUST_TIER_OFFICIAL, nil,
		pluginhost.CapNetDial, "/salp/official/immutable/1.0"); err != nil {
		t.Fatalf("sibling should have been (wrongly) authorized, got %v", err)
	}
	t.Logf("CONFIRMED: scope /salp/official/im authorizes /salp/official/immutable/1.0")
	// Same confusion inside the community namespace: a truncated scope
	// "/pub/<4 hex>" still matches the full 16-hex publisher prefix path.
	pub := make([]byte, 32)
	copy(pub, []byte("0123456789abcdef0123456789abcdef"))
	prefix := pluginhost.PublisherKeyPrefix(pub)
	if err := g.Grant("q", []*pb.Capability{
		{Type: pluginhost.CapNetDial, Scope: "/pub/" + prefix[:4]},
	}); err != nil {
		t.Fatal(err)
	}
	proto := "/pub/" + prefix + "/other/1.0"
	if err := g.CheckProtocol("q", pb.TrustTier_TRUST_TIER_COMMUNITY, pub,
		pluginhost.CapNetDial, proto); err != nil {
		t.Fatalf("expected truncated-scope match, got %v", err)
	}
	t.Logf("CONFIRMED: scope /pub/%s matches full-prefix protocol %s", prefix[:4], proto)
}

// ---------------------------------------------------------------------------
// PH-3: EnablePlugin(false) neither unregisters builtin protocols nor stops
// the runtime: a disabled plugin keeps serving inbound streams, and WASM
// plugins cannot be re-enabled without an explicit stop.
// ---------------------------------------------------------------------------

type mockStream struct {
	net.Conn
	proto string
	peer  string
}

func (s *mockStream) ProtocolID() string { return s.proto }
func (s *mockStream) PeerID() string     { return s.peer }

type mockMux struct {
	mu     sync.Mutex
	protos map[string]transport.StreamHandler
}

func newMockMux() *mockMux { return &mockMux{protos: make(map[string]transport.StreamHandler)} }

func (m *mockMux) OpenStream(context.Context, string, string) (transport.Stream, error) {
	return nil, errors.New("mock: no backend")
}
func (m *mockMux) RegisterProtocol(id string, h transport.StreamHandler) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.protos[id]; exists {
		return errors.New("transport: protocol already registered")
	}
	m.protos[id] = h
	return nil
}
func (m *mockMux) UnregisterProtocol(id string) {
	m.mu.Lock()
	delete(m.protos, id)
	m.mu.Unlock()
}
func (m *mockMux) Close() error { return nil }
func (m *mockMux) handler(id string) (transport.StreamHandler, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	h, ok := m.protos[id]
	return h, ok
}

type echoBuiltin struct{ proto string }

func (e *echoBuiltin) Manifest() *pb.PluginManifest {
	return &pb.PluginManifest{
		PluginId:    "demo",
		Name:        "Demo",
		Version:     "1.0.0",
		RuntimeType: pb.RuntimeType_RUNTIME_BUILTIN,
		ProtocolIds: []string{e.proto},
	}
}

func (e *echoBuiltin) Serve(ctx context.Context, conn net.Conn) error {
	buf := make([]byte, 64)
	n, err := conn.Read(buf)
	if err != nil {
		return err
	}
	_, err = conn.Write(buf[:n])
	return err
}

func TestDisabledPluginStillServesInbound(t *testing.T) {
	rootPub, rootPriv, err := ed25519Generate()
	if err != nil {
		t.Fatal(err)
	}
	trust := identity.NewTrustStore(rootPub)
	mgr, err := pluginhost.NewManager(t.TempDir(), trust)
	if err != nil {
		t.Fatal(err)
	}
	proto := "/salp/official/demo/1.0"
	if err := mgr.RegisterBuiltin(&echoBuiltin{proto: proto}); err != nil {
		t.Fatal(err)
	}
	_ = rootPriv
	mux := newMockMux()
	if err := mgr.ConfigureRuntime(nil, mux, nil, nil); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := mgr.StartPlugin(ctx, "demo"); err != nil {
		t.Fatal(err)
	}
	if _, ok := mux.handler(proto); !ok {
		t.Fatal("protocol not registered after start")
	}
	if err := mgr.EnablePlugin("demo", false); err != nil {
		t.Fatal(err)
	}
	// BUG: protocol handler is still registered although the plugin is disabled.
	if _, ok := mux.handler(proto); !ok {
		t.Logf("protocol unregistered on disable (expected by fix)")
	} else {
		// Deliver an inbound stream through the still-registered handler.
		client, server := net.Pipe()
		stream := &mockStream{Conn: server, proto: proto, peer: "remote-peer"}
		h, _ := mux.handler(proto)
		handlerDone := make(chan error, 1)
		go func() { handlerDone <- h(ctx, stream) }()
		go func() {
			_, _ = client.Write([]byte("ping"))
			buf := make([]byte, 4)
			_, _ = client.Read(buf) // consume echo if any
			_ = client.Close()
		}()
		select {
		case <-handlerDone:
			t.Logf("CONFIRMED: disabled plugin still accepted and served an inbound stream")
		case <-time.After(3 * time.Second):
			t.Log("handler did not complete (inconclusive)")
		}
	}
	// Re-enable + start for WASM-style runtimes fails with "already
	// instantiated"; for builtin it silently succeeds because protocols were
	// never removed.
	if err := mgr.EnablePlugin("demo", true); err != nil {
		t.Fatal(err)
	}
	if err := mgr.StartPlugin(ctx, "demo"); err != nil {
		t.Logf("re-start after disable: %v", err)
	}
}

// ---------------------------------------------------------------------------
// PH-4: Official index sequence anti-downgrade is defeated while the local
// floor is 0: a sequence=0 index is always accepted, keeps s.seq at 0, and
// lets arbitrarily old indexes (and a stale "current") be applied.
// ---------------------------------------------------------------------------

func threeRoots(t *testing.T) (*identity.TrustStore, []ed25519.PrivateKey) {
	t.Helper()
	ts := identity.NewTrustStore()
	var privs []ed25519.PrivateKey
	for range 3 {
		pub, priv, err := ed25519Generate()
		if err != nil {
			t.Fatal(err)
		}
		if err := ts.AddRoot(pub); err != nil {
			t.Fatal(err)
		}
		privs = append(privs, priv)
	}
	return ts, privs
}

func TestSeqZeroIndexDefeatsAntiDowngrade(t *testing.T) {
	trust, privs := threeRoots(t)
	store, err := updater.OpenOfficialIndexStore(t.TempDir(), trust)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	// A sequence=0 index is accepted and leaves the downgrade floor at 0.
	e0 := &pb.OfficialIndexEntry{CoreVersion: "1.0.0", Sequence: 0, TimestampUnix: now.Unix()}
	signIndex(t, e0, privs[0], privs[1])
	if err := store.Apply(e0, now); err != nil {
		t.Fatalf("seq=0 index rejected: %v", err)
	}
	// An old index (seq=1) is then accepted even though the "network" is far
	// ahead, because the floor never advanced past 0.
	e1 := &pb.OfficialIndexEntry{CoreVersion: "1.0.0", Sequence: 1, TimestampUnix: now.Unix()}
	signIndex(t, e1, privs[0], privs[1])
	if err := store.Apply(e1, now); err != nil {
		t.Fatalf("stale seq=1 index rejected unexpectedly: %v", err)
	}
	t.Logf("CONFIRMED: after a seq=0 index, floor stayed 0 and stale seq=1 applied")

	// Contrast: once a non-zero floor exists, rollback is rejected.
	store2, err := updater.OpenOfficialIndexStore(t.TempDir(), trust)
	if err != nil {
		t.Fatal(err)
	}
	e10 := &pb.OfficialIndexEntry{CoreVersion: "1.0.0", Sequence: 10, TimestampUnix: now.Unix()}
	signIndex(t, e10, privs[0], privs[1])
	if err := store2.Apply(e10, now); err != nil {
		t.Fatal(err)
	}
	e3 := &pb.OfficialIndexEntry{CoreVersion: "1.0.0", Sequence: 3, TimestampUnix: now.Unix()}
	signIndex(t, e3, privs[0], privs[1])
	if err := store2.Apply(e3, now); !errors.Is(err, updater.ErrReplay) {
		t.Fatalf("expected rollback rejection with floor 10, got %v", err)
	}

	// A seq=0 index also overwrites Current() (what the node gossips and
	// reports) without lowering the floor.
	store3, err := updater.OpenOfficialIndexStore(t.TempDir(), trust)
	if err != nil {
		t.Fatal(err)
	}
	e5 := &pb.OfficialIndexEntry{CoreVersion: "1.0.0", Sequence: 5, TimestampUnix: now.Unix()}
	signIndex(t, e5, privs[0], privs[1])
	if err := store3.Apply(e5, now); err != nil {
		t.Fatal(err)
	}
	e0b := &pb.OfficialIndexEntry{CoreVersion: "0.9.0", Sequence: 0, TimestampUnix: now.Unix()}
	signIndex(t, e0b, privs[0], privs[1])
	if err := store3.Apply(e0b, now); err != nil {
		t.Fatalf("seq=0 overwrite rejected: %v", err)
	}
	if cur := store3.Current(); cur.GetSequence() != 0 {
		t.Fatalf("current sequence = %d, want 0 (stale overwrite)", cur.GetSequence())
	}
	t.Logf("CONFIRMED: seq=0 index overwrote current (seq 5 -> 0) and is re-gossiped")
}

func signIndex(t *testing.T, e *pb.OfficialIndexEntry, privs ...ed25519.PrivateKey) {
	t.Helper()
	if err := updater.SignOfficialIndex(e, privs...); err != nil {
		t.Fatal(err)
	}
}

// ---------------------------------------------------------------------------
// PH-5: MailboxPull pulls with the node's GLOBAL identity key even for
// community plugins, while SelfIdentity advertises a SCOPED pseudonym:
// envelopes addressed to the identity the plugin advertises are never
// returned by pull.
// ---------------------------------------------------------------------------

func TestMailboxPullUsesGlobalNotScopedIdentity(t *testing.T) {
	rootPub, rootPriv, err := ed25519Generate()
	if err != nil {
		t.Fatal(err)
	}
	_ = identity.NewTrustStore(rootPub)
	ident, err := identity.GenerateNodeIdentity()
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ident.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	cert, err := identity.IssueAdmissionCert(identity.AdmissionCert{
		SubjectPubKey: ident.SignPublic,
		IssuedAt:      time.Now().Add(-time.Minute).Unix(),
		ExpiresAt:     time.Now().Add(time.Hour).Unix(),
	}, rootPriv)
	if err != nil {
		t.Fatal(err)
	}
	_ = cert
	prefix := pluginhost.PublisherKeyPrefix(pub)
	proto := "/pub/" + prefix + "/demo/1.0"
	guard := pluginhost.NewCapabilityGuard()
	if err := guard.Grant("demo", []*pb.Capability{
		{Type: pluginhost.CapMailboxPut, Scope: "*"},
		{Type: pluginhost.CapMailboxPull, Scope: "*"},
	}); err != nil {
		t.Fatal(err)
	}
	store, err := mailbox.NewStore("")
	if err != nil {
		t.Fatal(err)
	}
	host := pluginhost.NewLocalCoreHost("demo", pb.TrustTier_TRUST_TIER_COMMUNITY, pub, guard)
	host.Identity = ident
	host.Mailbox = store
	ctx := context.Background()

	_, scopedPub, err := host.SelfIdentity(ctx)
	if err != nil {
		t.Fatal(err)
	}
	globalPub, err := ident.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	if string(scopedPub) == string(globalPub) {
		t.Fatal("expected scoped pseudonym != global key")
	}

	// Remote sender addresses an envelope to the identity the plugin ADVERTISES.
	toScoped := mailbox.BlindEnvelope{
		EnvelopeID: "e-scoped", ProtocolID: proto,
		RecipientPubKey: append([]byte(nil), scopedPub...),
		Ciphertext:      []byte("hello-scoped"),
	}
	// Another sender addresses the node's global key.
	toGlobal := mailbox.BlindEnvelope{
		EnvelopeID: "e-global", ProtocolID: proto,
		RecipientPubKey: append([]byte(nil), globalPub...),
		Ciphertext:      []byte("hello-global"),
	}
	if err := store.PutEnvelope(ctx, toScoped); err != nil {
		t.Fatal(err)
	}
	if err := store.PutEnvelope(ctx, toGlobal); err != nil {
		t.Fatal(err)
	}
	raw, err := host.MailboxPull(ctx, proto, "", 64)
	if err != nil {
		t.Fatal(err)
	}
	var pulled []mailbox.BlindEnvelope
	if err := json.Unmarshal(raw, &pulled); err != nil {
		t.Fatal(err)
	}
	ids := make([]string, 0, len(pulled))
	for _, e := range pulled {
		ids = append(ids, e.EnvelopeID)
	}
	t.Logf("pulled envelope ids: %v (advertised identity is scoped: %x)", ids, scopedPub)
	has := func(id string) bool {
		for _, x := range ids {
			if x == id {
				return true
			}
		}
		return false
	}
	if !has("e-global") {
		t.Errorf("envelope for global key missing from pull")
	}
	if has("e-scoped") {
		t.Errorf("envelope for advertised scoped identity unexpectedly pulled")
	} else {
		t.Logf("CONFIRMED: pull uses the global key; envelopes addressed to the " +
			"advertised scoped identity are invisible to the plugin")
	}
}

// ---------------------------------------------------------------------------
// PH-6: LocalCoreHost.Trust is never wired in the production StartPlugin
// path, so salp_verify_peer reports EVERY peer as admitted, including
// revoked ones.
// ---------------------------------------------------------------------------

func TestVerifyPeerIgnoresRevocationWithoutTrustStore(t *testing.T) {
	rootPub, rootPriv, err := ed25519Generate()
	if err != nil {
		t.Fatal(err)
	}
	trust := identity.NewTrustStore(rootPub)
	peerIdent, err := identity.GenerateNodeIdentity()
	if err != nil {
		t.Fatal(err)
	}
	cert, err := identity.IssueAdmissionCert(identity.AdmissionCert{
		SubjectPubKey: peerIdent.SignPublic,
		IssuedAt:      time.Now().Add(-time.Minute).Unix(),
		ExpiresAt:     time.Now().Add(time.Hour).Unix(),
	}, rootPriv)
	if err != nil {
		t.Fatal(err)
	}
	pub := make([]byte, 32)
	copy(pub, []byte("pubkey-padded-to-32-bytes-xxxxxx"))
	guard := pluginhost.NewCapabilityGuard()

	// Production wiring (manager.StartPlugin): Trust left nil.
	prodHost := pluginhost.NewLocalCoreHost("demo", pb.TrustTier_TRUST_TIER_COMMUNITY, pub, guard)
	// Test wiring: Trust set.
	testHost := pluginhost.NewLocalCoreHost("demo", pb.TrustTier_TRUST_TIER_COMMUNITY, pub, guard)
	testHost.Trust = trust

	ctx := context.Background()
	okProd, errProd := prodHost.VerifyPeer(ctx, peerIdent.PeerID, cert)
	okTestBefore, _ := testHost.VerifyPeer(ctx, peerIdent.PeerID, cert)
	trust.RevokePeer(peerIdent.PeerID)
	okProdAfter, _ := prodHost.VerifyPeer(ctx, peerIdent.PeerID, cert)
	okTestAfter, _ := testHost.VerifyPeer(ctx, peerIdent.PeerID, cert)

	t.Logf("production host (Trust=nil): admitted before revoke=%v after revoke=%v (err=%v)",
		okProd, okProdAfter, errProd)
	t.Logf("wired host (Trust=set):     admitted before revoke=%v after revoke=%v",
		okTestBefore, okTestAfter)
	if !okProdAfter {
		t.Fatalf("expected production host to keep admitting the revoked peer")
	}
	if okTestAfter {
		t.Fatalf("expected wired host to reject the revoked peer")
	}
	t.Logf("CONFIRMED: without Trust wired, revoked peers are still reported admitted")
}

// ---------------------------------------------------------------------------
// PH-7: KV capability semantics are broken in two ways:
//  a) a numeric-scope kv:rw grant (the documented quota form) fails
//     Authorize for the auto-prefixed key, so the plugin cannot use KV;
//  b) the production StartPlugin path never sets LocalCoreHost.KVQuotaBytes,
//     so Guard.Consume is never called and KV is unbounded even when a
//     numeric quota scope is also granted.
// ---------------------------------------------------------------------------

func TestNumericKvGrantUnusableAndProductionQuotaUnbounded(t *testing.T) {
	pub := make([]byte, 32)
	copy(pub, []byte("pubkey-padded-to-32-bytes-xxxxxx"))
	guard := pluginhost.NewCapabilityGuard()
	if err := guard.Grant("site", []*pb.Capability{
		{Type: pluginhost.CapKVRW, Scope: "1048576"},
	}); err != nil {
		t.Fatal(err)
	}
	host := pluginhost.NewLocalCoreHost("site", pb.TrustTier_TRUST_TIER_COMMUNITY, pub, guard)
	// KVQuotaBytes deliberately left at 0, exactly as manager.StartPlugin does.
	ctx := context.Background()
	err := host.KVPut(ctx, "counter", []byte(strings.Repeat("x", 100)))
	if err == nil {
		t.Fatal("expected numeric-scope-only grant to fail Authorize on the prefixed key")
	}
	t.Logf("CONFIRMED (a): numeric-only kv:rw grant denies KV usage: %v", err)

	// User additionally grants "*"; now usage works but the byte quota never
	// applies because KVQuotaBytes == 0 skips Guard.Consume entirely.
	t.Log("MARKER: before second Grant")
	if err := guard.Grant("site", []*pb.Capability{
		{Type: pluginhost.CapKVRW, Scope: "*"},
		{Type: pluginhost.CapKVRW, Scope: "1048576"},
	}); err != nil {
		t.Fatal(err)
	}
	t.Log("MARKER: after second Grant")
	big := []byte(strings.Repeat("x", 5<<20)) // 5 MiB, five times the numeric quota
	t.Log("MARKER: before big KVPut")
	if err := host.KVPut(ctx, "blob", big); err != nil {
		t.Fatalf("expected unbounded put to succeed, got %v", err)
	}
	if used := guard.Usage("site", pluginhost.CapKVRW); used != 0 {
		t.Fatalf("expected Guard.Consume never called, usage=%d", used)
	}
	t.Logf("CONFIRMED (b): 5 MiB KV write accepted with 1 MiB numeric quota scope; " +
		"guard usage stays 0 (KVQuotaBytes unset in production)")

	// Contrast: with KVQuotaBytes wired (as corehost_test does), the quota bites.
	host2 := pluginhost.NewLocalCoreHost("site2", pb.TrustTier_TRUST_TIER_COMMUNITY, pub, guard)
	if err := guard.Grant("site2", []*pb.Capability{
		{Type: pluginhost.CapKVRW, Scope: "*"},
		{Type: pluginhost.CapKVRW, Scope: "1048576"},
	}); err != nil {
		t.Fatal(err)
	}
	host2.KVQuotaBytes = 1 << 20
	if err := host2.KVPut(ctx, "blob", big); err == nil {
		t.Fatal("expected quota denial with KVQuotaBytes wired")
	} else {
		t.Logf("control: wired host denies 5 MiB put: %v", err)
	}
}

// ---------------------------------------------------------------------------
// PH-8: Runtime grants made through the local API (Guard().Grant) are not
// written back to the persisted record; on restart the install-time grant
// set is resurrected, silently widening (or narrowing) effective access.
// ---------------------------------------------------------------------------

func TestRuntimeGrantNotPersistedResurrectsInstallGrants(t *testing.T) {
	rootPub, rootPriv, err := ed25519Generate()
	if err != nil {
		t.Fatal(err)
	}
	trust := identity.NewTrustStore(rootPub)
	ident, err := identity.GenerateNodeIdentity()
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ident.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	cert, err := identity.IssueAdmissionCert(identity.AdmissionCert{
		SubjectPubKey: ident.SignPublic,
		IssuedAt:      time.Now().Add(-time.Minute).Unix(),
		ExpiresAt:     time.Now().Add(time.Hour).Unix(),
	}, rootPriv)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	artifact := []byte("not-real-wasm")
	artifactPath := dir + "/plugin.wasm"
	if err := writeFile(artifactPath, artifact); err != nil {
		t.Fatal(err)
	}
	sum := sha256Sum(artifact)
	manifest := &pb.PluginManifest{
		PluginId: "echo", Name: "Echo", Version: "0.1.0",
		RuntimeType:     pb.RuntimeType_RUNTIME_WASM_SANDBOX,
		ProtocolIds:     []string{"/pub/" + pluginhost.PublisherKeyPrefix(pub) + "/echo/0.1.0/echo"},
		ArtifactSha256:  sum,
		ArtifactSize:    uint64(len(artifact)),
		PublisherPubkey: pub, AdmissionCert: cert,
	}
	priv, err := ident.PrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	if err := pluginhost.SignPluginManifestCommunity(manifest, priv); err != nil {
		t.Fatal(err)
	}
	manifestRaw, err := protojson.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeFile(dir+"/manifest.json", manifestRaw); err != nil {
		t.Fatal(err)
	}
	mgrDir := t.TempDir()
	mgr, err := pluginhost.NewManager(mgrDir, trust)
	if err != nil {
		t.Fatal(err)
	}
	// Install with a BROAD grant...
	if _, err := mgr.InstallPlugin(context.Background(), dir, []pb.Capability{
		{Type: pluginhost.CapNetDial, Scope: "*"},
	}); err != nil {
		t.Fatal(err)
	}
	// ...then the operator NARROWS it at runtime via the local API path.
	if err := mgr.Guard().Grant("echo", []*pb.Capability{
		{Type: pluginhost.CapNetDial, Scope: "/pub/abc/"},
	}); err != nil {
		t.Fatal(err)
	}
	// Restart: loadRecords re-grants the RECORD's (install-time) set.
	reloaded, err := pluginhost.NewManager(mgrDir, trust)
	if err != nil {
		t.Fatal(err)
	}
	caps := reloaded.Guard().Capabilities("echo")
	t.Logf("grants after restart: %+v", caps)
	found := false
	for _, c := range caps {
		if c.GetType() == pluginhost.CapNetDial && c.GetScope() == "*" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected resurrected broad install-time grant, got %+v", caps)
	}
	t.Logf("CONFIRMED: runtime-narrowed grant lost; install-time \"*\" grant resurrected")
}

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

func ed25519Generate() (ed25519.PublicKey, ed25519.PrivateKey, error) {
	return ed25519.GenerateKey(rand.Reader)
}

func writeFile(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o600)
}

func sha256Sum(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

var _ = protojson.MarshalOptions{}
