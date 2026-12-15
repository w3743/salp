package socks5

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strconv"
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

func startEcho(t *testing.T) (string, uint16, func()) {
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
	addr := ln.Addr().(*net.TCPAddr)
	return addr.String(), uint16(addr.Port), func() { _ = ln.Close() }
}

func TestSOCKS5ConnectAndPolicy(t *testing.T) {
	targetAddr, port, stop := startEcho(t)
	defer stop()
	handler, err := NewHandler(Config{
		Authorize:    func(peer string) bool { return peer == "admitted-peer" },
		AllowedPorts: map[uint16]bool{port: true},
		Dialer: func(ctx context.Context, network, address string) (net.Conn, error) {
			want := net.JoinHostPort("8.8.8.8", strconv.Itoa(int(port)))
			if address != want {
				return nil, fmt.Errorf("unexpected target %q", address)
			}
			return (&net.Dialer{}).DialContext(ctx, network, targetAddr)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	mux := &pipeMux{handler: handler.HandleStream, peer: "admitted-peer"}
	stream, err := mux.OpenStream(context.Background(), "admitted-peer", ProtocolSocks5)
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	_ = stream.SetDeadline(time.Now().Add(5 * time.Second))

	// Greeting: no-auth.
	if _, err := stream.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatal(err)
	}
	greet := make([]byte, 2)
	if _, err := io.ReadFull(stream, greet); err != nil {
		t.Fatal(err)
	}
	if greet[0] != 0x05 || greet[1] != 0x00 {
		t.Fatalf("greeting reply = %v", greet)
	}
	ip := net.ParseIP("8.8.8.8").To4()
	req := []byte{0x05, 0x01, 0x00, 0x01, ip[0], ip[1], ip[2], ip[3], 0, 0}
	binary.BigEndian.PutUint16(req[8:10], port)
	if _, err := stream.Write(req); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 10)
	if _, err := io.ReadFull(stream, reply); err != nil {
		t.Fatal(err)
	}
	if reply[0] != 0x05 || reply[1] != 0x00 {
		t.Fatalf("connect reply = %v", reply)
	}
	if _, err := stream.Write([]byte("socks-data")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len("socks-data"))
	if _, err := io.ReadFull(stream, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != "socks-data" {
		t.Fatalf("echo = %q", buf)
	}
}

func TestSOCKS5RejectsDisallowedPort(t *testing.T) {
	handler, err := NewHandler(Config{
		Authorize:    func(string) bool { return true },
		AllowedPorts: map[uint16]bool{443: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	mux := &pipeMux{handler: handler.HandleStream, peer: "p"}
	stream, err := mux.OpenStream(context.Background(), "p", ProtocolSocks5)
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	_ = stream.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = stream.Write([]byte{0x05, 0x01, 0x00})
	greet := make([]byte, 2)
	if _, err := io.ReadFull(stream, greet); err != nil {
		t.Fatal(err)
	}
	req := []byte{0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, 0, 22}
	_, _ = stream.Write(req)
	reply := make([]byte, 10)
	if _, err := io.ReadFull(stream, reply); err != nil {
		t.Fatal(err)
	}
	if reply[1] == 0x00 {
		t.Fatal("disallowed port should not succeed")
	}
}
