package transport

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"math/big"
	"net"
	"sync"
	"testing"
	"time"
)

// pipeBackend adapts an in-process TCP listener to OverlayBackend for tests.
type pipeBackend struct {
	mu   sync.Mutex
	ln   net.Listener
	addr string
}

func (b *pipeBackend) Start(_ context.Context, _ GlobalMeshConfig) error { return nil }
func (b *pipeBackend) Dial(ctx context.Context, addr string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, "tcp", addr)
}
func (b *pipeBackend) Listen(_ context.Context, _ uint16) (net.Listener, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	b.mu.Lock()
	b.ln = ln
	b.addr = ln.Addr().String()
	b.mu.Unlock()
	return ln, nil
}
func (b *pipeBackend) AddPeers([]string) error { return nil }
func (b *pipeBackend) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.ln != nil {
		return b.ln.Close()
	}
	return nil
}

func TestMuxDispatchByProtocol(t *testing.T) {
	backend := &pipeBackend{}
	m := newTestMux(t, backend)
	if err := m.Start(context.Background(), GlobalMeshConfig{}); err != nil {
		t.Fatal(err)
	}
	defer m.Close()

	got := make(chan string, 1)
	if err := m.RegisterProtocol("/salp/official/im/1.0", func(ctx context.Context, s Stream) error {
		buf := make([]byte, 4)
		if _, err := io.ReadFull(s, buf); err != nil {
			return err
		}
		got <- string(buf)
		_, err := s.Write([]byte("pong"))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := m.RegisterProtocol("/salp/official/im/1.0", func(ctx context.Context, s Stream) error { return nil }); err == nil {
		t.Fatal("duplicate registration should fail")
	}
	stream, err := m.OpenStream(context.Background(), m.ListenAddr(), "/salp/official/im/1.0")
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	if _, err := stream.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(stream, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != "pong" {
		t.Fatalf("got %q", buf)
	}
	if p := <-got; p != "ping" {
		t.Fatalf("handler got %q", p)
	}
}

func TestMuxRejectsUnknownProtocol(t *testing.T) {
	backend := &pipeBackend{}
	m := newTestMux(t, backend)
	if err := m.Start(context.Background(), GlobalMeshConfig{}); err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	stream, err := m.OpenStream(context.Background(), m.ListenAddr(), "/unknown")
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	_ = stream.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 1)
	if _, err := stream.Read(buf); err == nil {
		t.Fatal("expected unknown protocol stream to be closed")
	}
}

func TestPingDropPeerAndProbeServer(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	peerPub, peerPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()
	go func() {
		_ = ServeProbeStream(peerPriv, &streamConn{Conn: server, protocolID: ProbeProtocolID, peerID: "me"}, true)
	}()
	res, err := PingDropPeer(context.Background(), client, priv, peerPub, true)
	if err != nil {
		t.Fatal(err)
	}
	if res.LatencyMs > 1000 {
		t.Fatalf("unexpected latency %v", res.Latency)
	}
	// Wrong expected key must fail signature/identity verification.
	otherPub, _, _ := ed25519.GenerateKey(rand.Reader)
	server2, client2 := net.Pipe()
	defer server2.Close()
	defer client2.Close()
	go func() { _ = ServeProbeStream(peerPriv, &streamConn{Conn: server2}, true) }()
	if _, err := PingDropPeer(context.Background(), client2, priv, otherPub, true); err == nil {
		t.Fatal("expected key mismatch rejection")
	}
	_ = pub
}

func TestProbePeerLatencyConfiguration(t *testing.T) {
	backend := &pipeBackend{}
	m := newTestMux(t, backend)
	priv := m.serverTLS.Certificates[0].PrivateKey.(ed25519.PrivateKey)
	peerPub := priv.Public().(ed25519.PublicKey)
	if err := m.Start(context.Background(), GlobalMeshConfig{}); err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	if err := m.RegisterProtocol(ProbeProtocolID, func(ctx context.Context, s Stream) error {
		return ServeProbeStream(priv, s, true)
	}); err != nil {
		t.Fatal(err)
	}
	ConfigureProbe(m, priv, func(peerID string) (ed25519.PublicKey, error) {
		if peerID != m.ListenAddr() {
			return nil, errors.New("unknown peer")
		}
		return peerPub, nil
	})
	res, err := ProbePeerLatency(context.Background(), m.ListenAddr())
	if err != nil {
		t.Fatal(err)
	}
	if res.PeerID != m.ListenAddr() {
		t.Fatalf("peer id = %q", res.PeerID)
	}
	wrongPub, wrongPriv, _ := ed25519.GenerateKey(rand.Reader)
	if wrongPub.Equal(peerPub) {
		t.Fatal("same key")
	}
	stream, err := m.OpenStream(t.Context(), m.ListenAddr(), ProbeProtocolID)
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	if _, err = PingDropPeer(t.Context(), stream, wrongPriv, peerPub, false); err == nil {
		t.Fatal("accepted a probe signer different from the TLS member")
	}
}

func newTestMux(t *testing.T, backend OverlayBackend) *Mux {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	return NewStreamMux(backend, 1234, tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}, func(raw [][]byte) error {
		if len(raw) != 1 || string(raw[0]) != string(der) {
			return errors.New("untrusted test certificate")
		}
		return nil
	})
}

func TestMuxPinsMemberKey(t *testing.T) {
	m := newTestMux(t, &pipeBackend{})
	if err := m.Start(context.Background(), GlobalMeshConfig{}); err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	if st, err := m.OpenStream(context.Background(), "11111111111111111111111111111111@"+m.ListenAddr(), ProbeProtocolID); err == nil {
		st.Close()
		t.Fatal("wrong pinned peer accepted")
	}
}

func TestMuxAuthenticatedPeerQuotaIsolated(t *testing.T) {
	server := newTestMux(t, &pipeBackend{})
	other := newTestMux(t, &pipeBackend{})
	// Both independently generated identities are admitted by this test
	// server. They use the same loopback source IP but distinct TLS keys.
	serverCert := server.serverTLS.Certificates[0]
	otherCert := other.clientTLS.Certificates[0]
	server.serverTLS = ServerTLSConfig(serverCert, func(raw [][]byte) error {
		if len(raw) == 1 && (string(raw[0]) == string(serverCert.Certificate[0]) || string(raw[0]) == string(otherCert.Certificate[0])) {
			return nil
		}
		return errors.New("test peer not admitted")
	})
	server.serverTLS.NextProtos = []string{overlayALPN}
	other.clientTLS = server.clientTLS.Clone()
	other.clientTLS.Certificates = []tls.Certificate{otherCert}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	if err := server.Start(ctx, GlobalMeshConfig{}); err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	if err := server.RegisterProtocol("/hold", func(_ context.Context, s Stream) error {
		if _, err := s.Write([]byte{1}); err != nil {
			return err
		}
		_, err := io.Copy(io.Discard, s)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	open := func(client *Mux, want bool) Stream {
		t.Helper()
		s, err := client.OpenStream(ctx, server.ListenAddr(), "/hold")
		if err != nil {
			if want {
				t.Fatal(err)
			}
			return nil
		}
		_ = s.SetReadDeadline(time.Now().Add(2 * time.Second))
		_, err = io.ReadFull(s, make([]byte, 1))
		if (err == nil) != want {
			t.Fatalf("stream dispatched=%v, want %v; err=%v", err == nil, want, err)
		}
		if nerr, ok := err.(net.Error); ok && nerr.Timeout() {
			t.Fatal("over-quota connection was not promptly closed")
		}
		return s
	}
	for range muxPeerMaxConcurrent {
		defer open(server, true).Close()
	}
	if denied := open(server, false); denied != nil {
		denied.Close()
	}
	defer open(other, true).Close()
}

func TestMuxPeerBudgetRefill(t *testing.T) {
	m := newTestMux(t, &pipeBackend{})
	now := time.Now()
	for range muxPeerRateBurst {
		if !m.takePeerSlot("a", now) {
			t.Fatal("rate limited before burst allowance")
		}
		m.releasePeerSlot("a")
	}
	if m.takePeerSlot("a", now) || !m.takePeerSlot("b", now) {
		t.Fatal("rate limit not isolated")
	}
	if !m.takePeerSlot("a", now.Add(muxPeerRefillInterval)) {
		t.Fatal("token did not refill")
	}
	m.releasePeerSlot("a")
	if m.takePeerSlot("a", now.Add(muxPeerRefillInterval)) {
		t.Fatal("more than one token refilled")
	}
}
