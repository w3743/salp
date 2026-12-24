package pluginhost

import (
	"context"
	"io"
	"net"
	"testing"
	"time"

	"github.com/w3743/salp/pkg/identity"
	"github.com/w3743/salp/pkg/pluginhost/pb"
	"github.com/w3743/salp/pkg/transport"
)

type demoBuiltin struct{ manifest *pb.PluginManifest }

func (d *demoBuiltin) Manifest() *pb.PluginManifest { return d.manifest }
func (d *demoBuiltin) Serve(ctx context.Context, conn net.Conn) error {
	defer conn.Close()
	buf := make([]byte, 64)
	for {
		n, err := conn.Read(buf)
		if n > 0 {
			if _, werr := conn.Write(buf[:n]); werr != nil {
				return werr
			}
		}
		if err != nil {
			if err == io.EOF {
				return nil
			}
			return err
		}
	}
}

type fakeMux struct {
	handlers map[string]transport.StreamHandler
	opened   []string
}

func (f *fakeMux) OpenStream(_ context.Context, peerID, protocolID string) (transport.Stream, error) {
	f.opened = append(f.opened, peerID+"|"+protocolID)
	return nil, nil
}
func (f *fakeMux) RegisterProtocol(id string, h transport.StreamHandler) error {
	f.handlers[id] = h
	return nil
}
func (f *fakeMux) UnregisterProtocol(id string) { delete(f.handlers, id) }
func (f *fakeMux) Close() error                 { return nil }

type testStreamConn struct {
	net.Conn
	protocol string
	peer     string
}

func (s *testStreamConn) ProtocolID() string { return s.protocol }
func (s *testStreamConn) PeerID() string     { return s.peer }

func TestBuiltinPluginProtocolRouting(t *testing.T) {
	mgr, err := NewManager("", identity.NewTrustStore())
	if err != nil {
		t.Fatal(err)
	}
	mux := &fakeMux{handlers: make(map[string]transport.StreamHandler)}
	mgr.ConfigureRuntime(nil, mux, nil, nil)
	plugin := &demoBuiltin{manifest: &pb.PluginManifest{
		PluginId: "demo", Name: "Demo", Version: "1.0.0",
		RuntimeType:  pb.RuntimeType_RUNTIME_BUILTIN,
		Capabilities: []*pb.Capability{{Type: CapNetListen, Scope: "/"}},
		ProtocolIds:  []string{"/salp/official/demo/1.0"},
	}}
	if err := mgr.RegisterBuiltin(plugin); err != nil {
		t.Fatal(err)
	}
	if err := mgr.StartPlugin(context.Background(), "demo"); err != nil {
		t.Fatal(err)
	}
	handler := mux.handlers["/salp/official/demo/1.0"]
	if handler == nil {
		t.Fatal("builtin protocol was not registered on mux")
	}
	client, server := net.Pipe()
	defer client.Close()
	stream := &testStreamConn{Conn: server, protocol: "/salp/official/demo/1.0", peer: "p1"}
	done := make(chan error, 1)
	go func() { done <- handler(context.Background(), stream) }()
	if _, err := client.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(client, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != "ping" {
		t.Fatalf("echo = %q", buf)
	}
	_ = client.Close()
	<-done
	if err := mgr.StopPlugin(context.Background(), "demo"); err != nil {
		t.Fatal(err)
	}
	if _, ok := mux.handlers["/salp/official/demo/1.0"]; ok {
		t.Fatal("protocol still registered after StopPlugin")
	}
}

func TestDisablePluginClosesRuntimeStreams(t *testing.T) {
	mgr, err := NewManager("", identity.NewTrustStore())
	if err != nil {
		t.Fatal(err)
	}
	mux := &fakeMux{handlers: make(map[string]transport.StreamHandler)}
	mgr.ConfigureRuntime(nil, mux, nil, nil)
	plugin := &demoBuiltin{manifest: &pb.PluginManifest{
		PluginId: "demo", Name: "Demo", Version: "1.0.0",
		RuntimeType:  pb.RuntimeType_RUNTIME_BUILTIN,
		Capabilities: []*pb.Capability{{Type: CapNetListen, Scope: "/"}},
		ProtocolIds:  []string{"/salp/official/demo/1.0"},
	}}
	if err := mgr.RegisterBuiltin(plugin); err != nil {
		t.Fatal(err)
	}
	if err := mgr.StartPlugin(context.Background(), "demo"); err != nil {
		t.Fatal(err)
	}
	stream, err := mgr.Builtin().OpenStream(context.Background(), "demo")
	if err != nil {
		t.Fatalf("open stream: %v", err)
	}
	if err := mgr.EnablePlugin("demo", false); err != nil {
		t.Fatalf("disable: %v", err)
	}
	stream.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 4)
	if _, err := stream.Read(buf); err == nil {
		t.Fatal("stream survived disable (M16)")
	}
	if _, ok := mux.handlers["/salp/official/demo/1.0"]; ok {
		t.Fatal("protocol still registered after disable")
	}
}

func TestRegisterBuiltinEnforcesOfficialNamespace(t *testing.T) {
	mgr, err := NewManager("", identity.NewTrustStore())
	if err != nil {
		t.Fatal(err)
	}
	bad := &demoBuiltin{manifest: &pb.PluginManifest{
		PluginId: "bad", Name: "Bad", Version: "1.0.0",
		RuntimeType:  pb.RuntimeType_RUNTIME_BUILTIN,
		Capabilities: []*pb.Capability{{Type: CapNetListen, Scope: "/"}},
		ProtocolIds:  []string{"/pub/abc/bad/1.0/echo"},
	}}
	if err := mgr.RegisterBuiltin(bad); err == nil {
		t.Fatal("builtin plugin with non-official namespace must be rejected")
	}
}

func TestConfigureRuntimeMovesStartedBuiltinProtocols(t *testing.T) {
	mgr, err := NewManager("", identity.NewTrustStore())
	if err != nil {
		t.Fatal(err)
	}
	first := &fakeMux{handlers: make(map[string]transport.StreamHandler)}
	if err := mgr.ConfigureRuntime(nil, first, nil, nil); err != nil {
		t.Fatal(err)
	}
	plugin := &demoBuiltin{manifest: &pb.PluginManifest{
		PluginId: "joined", Name: "Joined", Version: "1.0.0",
		RuntimeType:  pb.RuntimeType_RUNTIME_BUILTIN,
		Capabilities: []*pb.Capability{{Type: CapNetListen, Scope: "/"}},
		ProtocolIds:  []string{"/salp/official/joined/1.0"},
	}}
	if err := mgr.RegisterBuiltin(plugin); err != nil {
		t.Fatal(err)
	}
	if err := mgr.StartPlugin(context.Background(), "joined"); err != nil {
		t.Fatal(err)
	}
	if first.handlers["/salp/official/joined/1.0"] == nil {
		t.Fatal("protocol missing on initial mux")
	}
	second := &fakeMux{handlers: make(map[string]transport.StreamHandler)}
	if err := mgr.ConfigureRuntime(nil, second, nil, nil); err != nil {
		t.Fatal(err)
	}
	if _, ok := first.handlers["/salp/official/joined/1.0"]; ok {
		t.Fatal("protocol left registered on old mux")
	}
	handler := second.handlers["/salp/official/joined/1.0"]
	if handler == nil {
		t.Fatal("started builtin protocol not registered on new mux")
	}
	client, server := net.Pipe()
	defer client.Close()
	done := make(chan error, 1)
	go func() {
		done <- handler(context.Background(), &testStreamConn{Conn: server, protocol: "/salp/official/joined/1.0", peer: "p1"})
	}()
	if _, err := client.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(client, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("echo = %q, %v", buf, err)
	}
	_ = client.Close()
	<-done
}

func TestLocalCoreHostReadsDynamicMux(t *testing.T) {
	guard := NewCapabilityGuard()
	if err := guard.Grant("plugin-a", []*pb.Capability{{Type: CapNetDial, Scope: "/salp/official/x/"}}); err != nil {
		t.Fatal(err)
	}
	first := &fakeMux{handlers: make(map[string]transport.StreamHandler)}
	second := &fakeMux{handlers: make(map[string]transport.StreamHandler)}
	host := NewLocalCoreHost("plugin-a", pb.TrustTier_TRUST_TIER_OFFICIAL, nil, guard)
	var current transport.StreamMux = first
	host.Mux = first
	host.MuxProvider = func() transport.StreamMux { return current }
	if _, err := host.DialStream(context.Background(), "peer-a", "/salp/official/x/1.0", ""); err != nil {
		t.Fatal(err)
	}
	current = second
	if _, err := host.DialStream(context.Background(), "peer-b", "/salp/official/x/1.0", ""); err != nil {
		t.Fatal(err)
	}
	if len(first.opened) != 1 || first.opened[0] != "peer-a|/salp/official/x/1.0" {
		t.Fatalf("initial mux opens = %v", first.opened)
	}
	if len(second.opened) != 1 || second.opened[0] != "peer-b|/salp/official/x/1.0" {
		t.Fatalf("switched mux opens = %v", second.opened)
	}
}

func TestBuiltinStartDuringRuntimeSwitch(t *testing.T) {
	mgr, err := NewManager("", identity.NewTrustStore())
	if err != nil {
		t.Fatal(err)
	}
	const id = "concurrent"
	const protocol = "/salp/official/concurrent/1.0"
	if err := mgr.RegisterBuiltin(&demoBuiltin{manifest: &pb.PluginManifest{
		PluginId: id, Name: "Concurrent", Version: "1.0.0",
		RuntimeType:  pb.RuntimeType_RUNTIME_BUILTIN,
		Capabilities: []*pb.Capability{{Type: CapNetListen, Scope: "/"}},
		ProtocolIds:  []string{protocol},
	}}); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	for range 256 {
		first := &fakeMux{handlers: make(map[string]transport.StreamHandler)}
		second := &fakeMux{handlers: make(map[string]transport.StreamHandler)}
		if err := mgr.ConfigureRuntime(nil, first, nil, nil); err != nil {
			t.Fatal(err)
		}
		start := make(chan struct{})
		done := make(chan error, 2)
		go func() {
			<-start
			done <- mgr.StartPlugin(ctx, id)
		}()
		go func() {
			<-start
			done <- mgr.ConfigureRuntime(nil, second, nil, nil)
		}()
		close(start)
		err1, err2 := <-done, <-done
		if err1 != nil || err2 != nil {
			t.Fatalf("concurrent start and move failed: %v, %v", err1, err2)
		}
		if first.handlers[protocol] != nil || second.handlers[protocol] == nil {
			t.Fatal("running builtin must be reachable only through the current mux")
		}
		if err := mgr.StopPlugin(ctx, id); err != nil {
			t.Fatal(err)
		}
	}
}

type peerCapturingBuiltin struct {
	manifest *pb.PluginManifest
	seen     chan string
}

func (d *peerCapturingBuiltin) Manifest() *pb.PluginManifest { return d.manifest }
func (d *peerCapturingBuiltin) Serve(ctx context.Context, conn net.Conn) error {
	d.seen <- PeerIDFromContext(ctx)
	return nil
}

func TestBuiltinServeContextCarriesPeerID(t *testing.T) {
	mgr, err := NewManager("", identity.NewTrustStore())
	if err != nil {
		t.Fatal(err)
	}
	mux := &fakeMux{handlers: make(map[string]transport.StreamHandler)}
	mgr.ConfigureRuntime(nil, mux, nil, nil)
	plugin := &peerCapturingBuiltin{
		manifest: &pb.PluginManifest{
			PluginId: "peerctx", Name: "PeerCtx", Version: "1.0.0",
			RuntimeType:  pb.RuntimeType_RUNTIME_BUILTIN,
			Capabilities: []*pb.Capability{{Type: CapNetListen, Scope: "/"}},
			ProtocolIds:  []string{"/salp/official/peerctx/1.0"},
		},
		seen: make(chan string, 1),
	}
	if err := mgr.RegisterBuiltin(plugin); err != nil {
		t.Fatal(err)
	}
	if err := mgr.StartPlugin(context.Background(), "peerctx"); err != nil {
		t.Fatal(err)
	}
	handler := mux.handlers["/salp/official/peerctx/1.0"]
	if handler == nil {
		t.Fatal("protocol not registered")
	}
	client, server := net.Pipe()
	defer client.Close()
	go func() {
		_ = handler(context.Background(), &testStreamConn{Conn: server, protocol: "/salp/official/peerctx/1.0", peer: "p9"})
	}()
	select {
	case got := <-plugin.seen:
		if got != "p9" {
			t.Fatalf("PeerIDFromContext = %q, want p9", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("serve context peer id never observed")
	}
}
