package tunnel

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/w3743/salp/pkg/transport"
)

type pipeStream struct {
	net.Conn
	protocol string
	peer     string
}

func (s *pipeStream) ProtocolID() string { return s.protocol }
func (s *pipeStream) PeerID() string     { return s.peer }

type pipeMux struct {
	handler func(context.Context, transport.Stream) error
	peer    string
}

func (m *pipeMux) OpenStream(ctx context.Context, peerID, protocolID string) (transport.Stream, error) {
	client, server := net.Pipe()
	go func() {
		_ = m.handler(ctx, &pipeStream{Conn: server, protocol: protocolID, peer: m.peer})
		_ = server.Close()
	}()
	return &pipeStream{Conn: client, protocol: protocolID, peer: peerID}, nil
}
func (m *pipeMux) RegisterProtocol(string, transport.StreamHandler) error { return nil }
func (m *pipeMux) UnregisterProtocol(string)                              {}
func (m *pipeMux) Close() error                                           { return nil }

func startEcho(t *testing.T) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(c)
		}
	}()
	return ln.Addr().String(), func() { _ = ln.Close() }
}

func TestTunnelForwardAndAdmission(t *testing.T) {
	target, stop := startEcho(t)
	defer stop()
	svc, err := NewService(Config{
		Targets:   map[string]string{"echo": target},
		Authorize: func(peer string) bool { return peer == "admitted-peer" },
	})
	if err != nil {
		t.Fatal(err)
	}
	mux := &pipeMux{handler: svc.HandleStream, peer: "admitted-peer"}
	stream, err := Client(context.Background(), mux, "admitted-peer", "echo")
	if err != nil {
		t.Fatalf("client handshake: %v", err)
	}
	defer stream.Close()
	_ = stream.SetDeadline(time.Now().Add(5 * time.Second))
	payload := bytes.Repeat([]byte("tunnel-data"), 1024)
	if _, err := stream.Write(payload); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len(payload))
	if _, err := io.ReadFull(stream, buf); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(buf, payload) {
		t.Fatal("tunnel changed the echoed payload")
	}

	// Unknown target is rejected.
	if _, err := Client(context.Background(), mux, "admitted-peer", "missing"); err == nil {
		t.Fatal("unknown target should be rejected")
	}
	// Unadmitted peer is rejected.
	deniedMux := &pipeMux{handler: svc.HandleStream, peer: "stranger"}
	if _, err := Client(context.Background(), deniedMux, "stranger", "echo"); err == nil {
		t.Fatal("unadmitted peer should be rejected")
	}
	if _, err := NewService(Config{Targets: map[string]string{"x": target}}); err == nil {
		t.Fatal("nil authorize callback must be rejected")
	}
	var _ = errors.Is
}
