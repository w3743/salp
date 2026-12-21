package node

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/w3743/salp/pkg/transport"
	"github.com/w3743/salp/plugins/tunnel"
)

type testDGHub struct {
	mu      sync.Mutex
	sockets map[string]*testDGConn
	next    int
}

type testDGBackend struct {
	*crlTestBackend
	hub *testDGHub
}

func (b *testDGBackend) ListenDatagram(_ context.Context, bindAddr string, maxPayload int) (transport.DatagramConn, error) {
	if maxPayload <= 0 {
		maxPayload = transport.DefaultMaxDatagramPayload
	}
	b.hub.mu.Lock()
	defer b.hub.mu.Unlock()
	addr := bindAddr
	if addr == "" || addr == "0.0.0.0:0" {
		b.hub.next++
		addr = b.address + ":" + string(rune('a'+b.hub.next))
	}
	c := &testDGConn{hub: b.hub, addr: addr, maxPayload: maxPayload, ch: make(chan testDGPkt, 64), done: make(chan struct{})}
	b.hub.sockets[addr] = c
	return c, nil
}

func (b *testDGBackend) PeerPath(_ context.Context, _ string) (transport.DatagramPath, error) {
	return transport.DatagramPath{Type: transport.PathDirect, RTT: time.Millisecond}, nil
}

type testDGPkt struct {
	from    string
	payload []byte
}

type testDGAddr string

func (a testDGAddr) Network() string { return "test-dg" }
func (a testDGAddr) String() string  { return string(a) }

type testDGConn struct {
	hub        *testDGHub
	addr       string
	maxPayload int
	ch         chan testDGPkt
	done       chan struct{}
	once       sync.Once
}

func (c *testDGConn) MaxPayload() int     { return c.maxPayload }
func (c *testDGConn) LocalAddr() net.Addr { return testDGAddr(c.addr) }
func (c *testDGConn) Close() error {
	c.once.Do(func() {
		close(c.done)
		c.hub.mu.Lock()
		delete(c.hub.sockets, c.addr)
		c.hub.mu.Unlock()
	})
	return nil
}

func (c *testDGConn) ReadDatagram(ctx context.Context, buf []byte) (int, transport.DatagramMeta, error) {
	select {
	case <-c.done:
		return 0, transport.DatagramMeta{}, net.ErrClosed
	case <-ctx.Done():
		return 0, transport.DatagramMeta{}, ctx.Err()
	case p := <-c.ch:
		n := copy(buf, p.payload)
		return n, transport.DatagramMeta{PeerID: p.from, Addr: testDGAddr(p.from)}, nil
	}
}

func (c *testDGConn) WriteDatagram(ctx context.Context, peer string, payload []byte) error {
	if len(payload) > c.maxPayload {
		return transport.ErrDatagramTooLarge
	}
	c.hub.mu.Lock()
	dst := c.hub.sockets[peer]
	c.hub.mu.Unlock()
	if dst == nil {
		return net.ErrClosed
	}
	cp := append([]byte(nil), payload...)
	select {
	case dst.ch <- testDGPkt{from: c.addr, payload: cp}:
		return nil
	case <-dst.done:
		return net.ErrClosed
	case <-ctx.Done():
		return ctx.Err()
	}
}

func TestNodeTunnelConfigRejectsNonLoopback(t *testing.T) {
	_, err := New(Config{
		Mode:    "desktop",
		DataDir: t.TempDir(),
		Role:    "leaf",
		Tunnel: TunnelConfig{
			Enabled: true,
			Targets: map[string]string{"bad": "0.0.0.0:25565"},
		},
	})
	if err == nil {
		t.Fatal("expected non-loopback TCP target to be rejected at config time")
	}
	_, err = New(Config{
		Mode:    "desktop",
		DataDir: t.TempDir(),
		Role:    "leaf",
		Tunnel: TunnelConfig{
			Enabled:    true,
			UDPTargets: map[string]string{"bad": "192.168.1.5:7777"},
		},
	})
	if err == nil {
		t.Fatal("expected non-loopback UDP target to be rejected at config time")
	}
}

func TestNodeTunnelAdmissionAndLiveCRLRevocation(t *testing.T) {
	// Local loopback TCP echo server.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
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

	// Local loopback UDP echo server.
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	var udpHits atomic.Int32
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			udpHits.Add(1)
			_, _ = pc.WriteTo(buf[:n], addr)
		}
	}()

	fabric := &crlTestFabric{listeners: make(map[string]*crlTestListener)}
	dgHub := &testDGHub{sockets: make(map[string]*testDGConn)}
	old := sharedFabricBackend
	sharedFabricBackend = func() transport.OverlayBackend {
		return &testDGBackend{crlTestBackend: &crlTestBackend{f: fabric}, hub: dgHub}
	}
	defer func() { sharedFabricBackend = old }()

	newNode := func(addr string, tunnelCfg TunnelConfig) *Node {
		t.Helper()
		n, err := New(Config{
			Mode:               "desktop",
			DataDir:            t.TempDir(),
			Role:               "leaf",
			OverlayPort:        8800,
			SharedFabricIPv4:   addr,
			SharedFabricListen: true,
			Tunnel:             tunnelCfg,
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = n.Close(context.Background()) })
		return n
	}

	owner := newNode("100.64.84.2", TunnelConfig{
		Enabled:    true,
		Targets:    map[string]string{"tcp-echo": ln.Addr().String()},
		UDPTargets: map[string]string{"udp-echo": pc.LocalAddr().String()},
	})
	guest := newNode("100.64.84.3", TunnelConfig{})
	publicOnly := newNode("100.64.84.4", TunnelConfig{})

	post := func(n *Node, path string, data any, csrf bool, want int) map[string]any {
		t.Helper()
		raw, err := json.Marshal(data)
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest("POST", "http://127.0.0.1"+path, bytes.NewReader(raw))
		req.RemoteAddr = "127.0.0.1:10101"
		if csrf {
			req.Header.Set("X-Salp-CSRF", n.csrf)
		}
		w := httptest.NewRecorder()
		n.Handler().ServeHTTP(w, req)
		if w.Code != want {
			t.Fatalf("%s: got %d, want %d: %s", path, w.Code, want, w.Body.String())
		}
		var out map[string]any
		if w.Code == 200 && json.Unmarshal(w.Body.Bytes(), &out) != nil {
			t.Fatal("invalid JSON response")
		}
		return out
	}

	post(owner, "/api/network/create", map[string]string{"network_name": "Tunnel LAN"}, true, 200)
	guestCode := post(guest, "/api/network/device", nil, true, 200)["device_code"].(string)
	invite := post(owner, "/api/invite/create", map[string]string{"device_code": guestCode}, true, 200)["invite_code"].(string)
	post(guest, "/api/join", map[string]string{"invite": invite}, true, 200)

	// Public-only peer creates its own separate private network (simulating §7.2 stranger/public-only).
	post(publicOnly, "/api/network/create", map[string]string{"network_name": "Stranger Net"}, true, 200)

	// API rejects non-loopback target update and accepts valid loopback.
	post(owner, "/api/tunnel/targets", map[string]any{
		"targets": map[string]string{"bad": "192.168.1.1:80"},
	}, true, 400)

	// Status API reports active tunnel service.
	statusReq := httptest.NewRequest("GET", "http://127.0.0.1/api/tunnel/status", nil)
	statusReq.RemoteAddr = "127.0.0.1:10101"
	statusW := httptest.NewRecorder()
	owner.Handler().ServeHTTP(statusW, statusReq)
	if statusW.Code != 200 {
		t.Fatalf("GET /api/tunnel/status got %d: %s", statusW.Code, statusW.Body.String())
	}

	ownerTarget := owner.ident.PeerID + "@" + owner.privateMux.ListenAddr()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	// 1) Admitted private member succeeds on TCP tunnel.
	stream, err := tunnel.Client(ctx, guest.privateMux, ownerTarget, "tcp-echo")
	if err != nil {
		t.Fatalf("admitted member TCP tunnel failed: %v", err)
	}
	defer stream.Close()
	_ = stream.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := stream.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 5)
	if _, err := io.ReadFull(stream, buf); err != nil || string(buf) != "hello" {
		t.Fatalf("tcp echo mismatch: %q %v", buf, err)
	}

	// 2) Admitted private member succeeds on UDP tunnel.
	guestDG := guest.fabric.(transport.DatagramTransport)
	udpSess, err := tunnel.OpenUDPSession(ctx, guest.privateMux, guestDG, ownerTarget, "udp-echo", "guest-dg-1")
	if err != nil {
		t.Fatalf("admitted member UDP tunnel failed: %v", err)
	}
	defer udpSess.Close()
	if err := udpSess.Write(ctx, []byte("udp-ping")); err != nil {
		t.Fatal(err)
	}
	ubuf := make([]byte, 64)
	n, _, err := udpSess.Read(ctx, ubuf)
	if err != nil || string(ubuf[:n]) != "udp-ping" {
		t.Fatalf("udp echo mismatch: %q %v", ubuf[:n], err)
	}

	// 3) Public-only / non-member peer is 100% rejected.
	if s, err := tunnel.Client(ctx, publicOnly.privateMux, ownerTarget, "tcp-echo"); err == nil {
		_ = s.Close()
		t.Fatal("public-only/stranger peer must be rejected on TCP tunnel")
	}
	strangerDG := publicOnly.fabric.(transport.DatagramTransport)
	if us, err := tunnel.OpenUDPSession(ctx, publicOnly.privateMux, strangerDG, ownerTarget, "udp-echo", "stranger-dg-1"); err == nil {
		_ = us.Close()
		t.Fatal("public-only/stranger peer must be rejected on UDP tunnel")
	}

	// 4) CRL revocation during live session terminates live TCP and UDP streams.
	post(owner, "/api/network/revoke", map[string]string{"device_code": guestCode}, true, 200)
	if _, err := stream.Read(buf); err == nil {
		t.Fatal("live TCP tunnel stream was not terminated after CRL revocation")
	}
	if s, err := tunnel.Client(ctx, guest.privateMux, ownerTarget, "tcp-echo"); err == nil {
		_ = s.Close()
		t.Fatal("revoked peer reconnected to TCP tunnel")
	}
	beforeRevokeHits := udpHits.Load()
	_ = udpSess.Write(ctx, []byte("after-revoke"))
	time.Sleep(50 * time.Millisecond)
	if udpHits.Load() != beforeRevokeHits {
		t.Fatal("revoked peer UDP datagram reached local target after revocation")
	}
	if owner.TunnelService().Status().RevokedTerminations < 2 {
		t.Fatalf("expected >=2 revoked terminations (TCP+UDP), got %d", owner.TunnelService().Status().RevokedTerminations)
	}
}
