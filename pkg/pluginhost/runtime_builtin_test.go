package pluginhost

import (
	"context"
	"io"
	"net"
	"testing"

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
}

func (f *fakeMux) OpenStream(context.Context, string, string) (transport.Stream, error) {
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
		RuntimeType: pb.RuntimeType_RUNTIME_BUILTIN,
		ProtocolIds: []string{"/salp/official/demo/1.0"},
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

func TestRegisterBuiltinEnforcesOfficialNamespace(t *testing.T) {
	mgr, err := NewManager("", identity.NewTrustStore())
	if err != nil {
		t.Fatal(err)
	}
	bad := &demoBuiltin{manifest: &pb.PluginManifest{
		PluginId: "bad", Name: "Bad", Version: "1.0.0",
		RuntimeType: pb.RuntimeType_RUNTIME_BUILTIN,
		ProtocolIds: []string{"/pub/abc/bad/1.0/echo"},
	}}
	if err := mgr.RegisterBuiltin(bad); err == nil {
		t.Fatal("builtin plugin with non-official namespace must be rejected")
	}
}
