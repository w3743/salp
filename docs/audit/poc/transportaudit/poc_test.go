//go:build auditpoc

// PoC tests for the transport/mux/probe/quota audit slice (TRN-1, TRN-2, TRN-3).
//
// TRN-1: quota/shaper hooks are registered on the Router but no relay data
//
//	path ever invokes Router.CheckQuotas (or IdleUploadShaper directly),
//	so third-party bytes flow uncharged and the relay ratio cap is never
//	applied. Demonstrated on the real dual-stack bridge handler.
//
// TRN-2: PING2 over a non-TLS conn drops both the channel binding and the
//
//	signer<->authenticated-peer check (probeChannel returns nil,nil), so
//	a response signed by a key that matches NO authenticated identity is
//	accepted. The identical mismatch over a real mux TLS stream is
//	rejected.
//
// TRN-3: IPv4 LAN discovery trusts a beacon's listen_addr verbatim; a peer
//
//	bound to 0.0.0.0 (the default bind) advertises "0.0.0.0:<port>" and
//	the receiver stores that undialable address instead of the source IP.
package transportaudit

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"math/big"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/w3743/salp/pkg/routing"
	"github.com/w3743/salp/pkg/transport"
	"github.com/w3743/salp/pkg/transport/discovery"
	"github.com/w3743/salp/pkg/transport/ipv6"
)

// --- shared test helpers (mirrors pkg/transport/transport_test.go) ---

type pipeBackend struct {
	ln   net.Listener
	addr string
}

func (b *pipeBackend) Start(context.Context, transport.GlobalMeshConfig) error { return nil }
func (b *pipeBackend) Dial(ctx context.Context, addr string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, "tcp", addr)
}
func (b *pipeBackend) Listen(context.Context, uint16) (net.Listener, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	b.ln = ln
	b.addr = ln.Addr().String()
	return ln, nil
}
func (b *pipeBackend) AddPeers([]string) error { return nil }
func (b *pipeBackend) Close() error {
	if b.ln != nil {
		return b.ln.Close()
	}
	return nil
}

func certFromPriv(t *testing.T, priv ed25519.PrivateKey) tls.Certificate {
	t.Helper()
	pub := priv.Public().(ed25519.PublicKey)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
}

func permissiveMux(t *testing.T, cert tls.Certificate) *transport.Mux {
	t.Helper()
	m := transport.NewStreamMux(&pipeBackend{}, 0, cert, func(raw [][]byte) error {
		if len(raw) != 1 {
			return errBadChain
		}
		return nil
	})
	if err := m.Start(context.Background(), transport.GlobalMeshConfig{}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	return m
}

var errBadChain = func() error { return io.ErrUnexpectedEOF }()

// probeStream re-implements the unexported transport.streamConn shape for the
// plaintext (non-TLS) probe case: net.Conn plus Stream identity methods.
type probeStream struct {
	net.Conn
	peerID string
}

func (s *probeStream) ProtocolID() string { return transport.ProbeProtocolID }
func (s *probeStream) PeerID() string     { return s.peerID }

// TRN-1 -------------------------------------------------------------------

// TestQuotaHooksDormantOnRelayPaths shows that pumping third-party bytes
// through the real dual-stack bridge handler never invokes the registered
// quota hooks (shaper + ledger-style counter), while a direct
// Router.CheckQuotas call does.
func TestQuotaHooksDormantOnRelayPaths(t *testing.T) {
	_, srvPriv, _ := ed25519.GenerateKey(rand.Reader)
	serverMux := permissiveMux(t, certFromPriv(t, srvPriv))
	_, cliPriv, _ := ed25519.GenerateKey(rand.Reader)
	clientMux := permissiveMux(t, certFromPriv(t, cliPriv))

	// Wire the router exactly like pkg/node/node.go: shaper first, then a
	// ledger-style billing hook.
	var hookCalls atomic.Int64
	shaper := routing.NewIdleUploadShaper(4*1024*1024, 0.30)
	rtr := routing.NewRouter(routing.RoleEdgeRelay)
	rtr.RegisterQuotaHook(shaper)
	rtr.RegisterQuotaHook(routing.QuotaFunc(func(context.Context, routing.FlowType, string, int64) error {
		hookCalls.Add(1)
		return nil
	}))

	// The real bridge handler with a counting black-hole upstream so bytes
	// can flow island -> bridge -> target.
	var bridged atomic.Int64
	if err := ipv6.ServeDualStackBridge(context.Background(), serverMux,
		func(_ context.Context, _ string) (net.Conn, error) {
			a, b := net.Pipe()
			go func() {
				buf := make([]byte, 32*1024)
				for {
					n, err := a.Read(buf)
					bridged.Add(int64(n))
					if err != nil {
						return
					}
				}
			}()
			return b, nil
		},
		"[2408::1]:443"); err != nil {
		t.Fatal(err)
	}

	stream, err := clientMux.OpenStream(context.Background(), serverMux.ListenAddr(), ipv6.DualStackBridgeProtocolID)
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	if _, err := io.WriteString(stream, "[2408::1]:443\n"); err != nil {
		t.Fatal(err)
	}
	head := make([]byte, 3)
	if _, err := io.ReadFull(stream, head); err != nil || string(head) != "OK\n" {
		t.Fatalf("bridge did not accept target: %q %v", head, err)
	}

	// Pump 400 KiB of third-party bytes island -> bridge -> upstream.
	const payload = 400 * 1024
	if _, err := stream.Write(make([]byte, payload)); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for bridged.Load() < payload && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if got := bridged.Load(); got < payload {
		t.Fatalf("bridge only forwarded %d of %d bytes", got, payload)
	}

	if got := shaper.Snapshot().TotalRelayedBytes; got != 0 {
		t.Fatalf("TRN-1: bridge relayed %d bytes but shaper accounted %d", payload, got)
	}
	if got := hookCalls.Load(); got != 0 {
		t.Fatalf("TRN-1: bridge path invoked quota hooks %d times", got)
	}

	// Control: the hooks work when CheckQuotas is actually called.
	if err := rtr.CheckQuotas(context.Background(), routing.FlowChat, "peer-x", payload); err != nil {
		t.Fatalf("control CheckQuotas: %v", err)
	}
	if got := hookCalls.Load(); got != 1 {
		t.Fatalf("control: CheckQuotas invoked hooks %d times", got)
	}
	if got := shaper.Snapshot().TotalRelayedBytes; got != payload {
		t.Fatalf("control: shaper accounted %d want %d", got, payload)
	}
	t.Log("TRN-1 confirmed: 400 KiB bridged with zero quota-hook invocations; CheckQuotas control charges correctly")
}

// TRN-2 -------------------------------------------------------------------

// TestPing2PlaintextDropsPeerBinding shows PING2 accepts a response signed by
// a key matching NO stream identity when the conn is not TLS (no channel
// binding), while the identical structural mismatch over a real mux TLS
// stream is rejected.
func TestPing2PlaintextDropsPeerBinding(t *testing.T) {
	_, reqPriv, _ := ed25519.GenerateKey(rand.Reader)
	_, respPriv, _ := ed25519.GenerateKey(rand.Reader)
	wrongPeerID := "ffffffffffffffffffffffffffffffff" // matches neither key

	// Plaintext path: stream views claim an identity matching neither signer.
	// probeChannel returns nil,nil, so both key<->peer checks are skipped and
	// the probe succeeds.
	plainSrv, plainCli := net.Pipe()
	go func() {
		_ = transport.ServeProbeStream(respPriv, &probeStream{Conn: plainSrv, peerID: wrongPeerID})
	}()
	res, err := transport.PingDropPeer(context.Background(), &probeStream{Conn: plainCli, peerID: wrongPeerID}, reqPriv, nil)
	if err != nil {
		t.Fatalf("TRN-2: plaintext probe with unmatched signer identity rejected: %v", err)
	}
	if res.PeerID != "" {
		t.Fatalf("unexpected peer id %q", res.PeerID)
	}
	t.Log("TRN-2a: plaintext probe ACCEPTED a response signer matching no authenticated identity")

	// TLS path via a real mux: the CLIENT mux cert is reqPriv's key, so the
	// server-side request check passes (reqPub hashes to the server's view
	// of stream.PeerID()), but the response is signed by respPriv while the
	// client's stream.PeerID() hashes the server cert -> the response-side
	// signer<->peer binding check must reject.
	_, srvKeyPriv, _ := ed25519.GenerateKey(rand.Reader)
	serverMux := permissiveMux(t, certFromPriv(t, srvKeyPriv))
	if err := serverMux.RegisterProtocol(transport.ProbeProtocolID, func(_ context.Context, s transport.Stream) error {
		return transport.ServeProbeStream(respPriv, s)
	}); err != nil {
		t.Fatal(err)
	}
	clientMux := permissiveMux(t, certFromPriv(t, reqPriv))

	stream, err := clientMux.OpenStream(context.Background(), serverMux.ListenAddr(), transport.ProbeProtocolID)
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	// stream.PeerID() hashes srvKeyPriv: the respPriv-signed response does
	// not hash to it, so the response-side signer<->identity check must
	// reject -- enforcement that only exists when a channel binding is
	// present.
	if _, err := transport.PingDropPeer(context.Background(), stream, reqPriv, nil); err == nil {
		t.Fatal("TRN-2: TLS probe accepted an unmatched signer (binding check not enforced)")
	} else {
		t.Logf("TRN-2b: TLS probe rejected as expected: %v", err)
	}
}

// TRN-3 -------------------------------------------------------------------

// TestLANDiscoveryZeroAddressBeacon shows the IPv4 LAN discovery store keeps
// a beacon's self-advertised "0.0.0.0:<port>" listen address verbatim instead
// of falling back to the observed source address, yielding an undialable peer.
func TestLANDiscoveryZeroAddressBeacon(t *testing.T) {
	found := make(chan string, 4)
	d, err := discovery.NewLANDiscovery(discovery.LANConfig{
		PeerID:     "node-me",
		ListenAddr: "127.0.0.1:0",
		OnPeer:     func(addr string) { found <- addr },
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := d.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer d.Close()

	sender, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()
	dst, err := net.ResolveUDPAddr("udp4", d.LocalAddr())
	if err != nil {
		t.Fatal(err)
	}

	send := func(listenAddr string) {
		raw, _ := json.Marshal(struct {
			Kind       string `json:"kind"`
			PeerID     string `json:"peer_id"`
			ListenAddr string `json:"listen_addr"`
			Timestamp  int64  `json:"timestamp"`
		}{"salp-lan-beacon", "node-them", listenAddr, time.Now().Unix()})
		if _, err := sender.WriteToUDP(raw, dst); err != nil {
			t.Fatal(err)
		}
	}

	// A real node bound to 0.0.0.0 advertises its LocalAddr verbatim.
	send("0.0.0.0:51234")
	select {
	case addr := <-found:
		host, _, _ := net.SplitHostPort(addr)
		if host != "0.0.0.0" {
			t.Fatalf("expected verbatim 0.0.0.0 beacon address, got %q", addr)
		}
		t.Logf("TRN-3 confirmed: peer stored as %q (undialable; observed source %s ignored)", addr, sender.LocalAddr())
	case <-time.After(3 * time.Second):
		t.Fatal("beacon with 0.0.0.0 listen_addr was not registered")
	}

	// Contrast: an empty listen_addr does fall back to the source address.
	send("")
	select {
	case addr := <-found:
		t.Logf("TRN-3 contrast: empty listen_addr fell back to source %q", addr)
	case <-time.After(3 * time.Second):
		t.Fatal("fallback beacon was not registered")
	}
}
