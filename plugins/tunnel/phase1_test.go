package tunnel

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/w3743/salp/pkg/transport"
)

// fakeDatagramHub routes datagrams in-memory between fakeDatagramConn instances.
type fakeDatagramHub struct {
	mu      sync.Mutex
	sockets map[string]*fakeDatagramConn
	nextIdx int
}

func newFakeDatagramHub() *fakeDatagramHub {
	return &fakeDatagramHub{sockets: make(map[string]*fakeDatagramConn)}
}

type fakeDatagramTransport struct {
	hub *fakeDatagramHub
}

func (f *fakeDatagramTransport) ListenDatagram(_ context.Context, bindAddr string, maxPayload int) (transport.DatagramConn, error) {
	if maxPayload <= 0 {
		maxPayload = transport.DefaultMaxDatagramPayload
	}
	f.hub.mu.Lock()
	defer f.hub.mu.Unlock()
	addr := bindAddr
	if addr == "" || addr == "0.0.0.0:0" {
		f.hub.nextIdx++
		addr = "fake-" + itoa(f.hub.nextIdx)
	}
	c := &fakeDatagramConn{
		hub:        f.hub,
		addr:       addr,
		maxPayload: maxPayload,
		ch:         make(chan fakePacket, 128),
		done:       make(chan struct{}),
	}
	f.hub.sockets[addr] = c
	return c, nil
}

func (f *fakeDatagramTransport) PeerPath(_ context.Context, _ string) (transport.DatagramPath, error) {
	return transport.DatagramPath{Type: transport.PathDirect, RTT: 2 * time.Millisecond}, nil
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [12]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}

type fakePacket struct {
	from    string
	payload []byte
}

type fakeAddr string

func (a fakeAddr) Network() string { return "fake-udp" }
func (a fakeAddr) String() string  { return string(a) }

type fakeDatagramConn struct {
	hub        *fakeDatagramHub
	addr       string
	maxPayload int
	ch         chan fakePacket
	done       chan struct{}
	once       sync.Once
}

func (c *fakeDatagramConn) MaxPayload() int     { return c.maxPayload }
func (c *fakeDatagramConn) LocalAddr() net.Addr { return fakeAddr(c.addr) }
func (c *fakeDatagramConn) Close() error {
	c.once.Do(func() {
		close(c.done)
		c.hub.mu.Lock()
		delete(c.hub.sockets, c.addr)
		c.hub.mu.Unlock()
	})
	return nil
}

func (c *fakeDatagramConn) ReadDatagram(ctx context.Context, buf []byte) (int, transport.DatagramMeta, error) {
	select {
	case <-c.done:
		return 0, transport.DatagramMeta{}, net.ErrClosed
	case <-ctx.Done():
		return 0, transport.DatagramMeta{}, ctx.Err()
	case pkt := <-c.ch:
		if len(pkt.payload) > c.maxPayload {
			return 0, transport.DatagramMeta{}, transport.ErrDatagramTooLarge
		}
		n := copy(buf, pkt.payload)
		return n, transport.DatagramMeta{
			PeerID: pkt.from,
			Addr:   fakeAddr(pkt.from),
			Path:   transport.DatagramPath{Type: transport.PathDirect, RTT: 2 * time.Millisecond},
		}, nil
	}
}

func (c *fakeDatagramConn) WriteDatagram(ctx context.Context, peerID string, payload []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(payload) > c.maxPayload {
		return transport.ErrDatagramTooLarge
	}
	c.hub.mu.Lock()
	dst := c.hub.sockets[peerID]
	c.hub.mu.Unlock()
	if dst == nil {
		return errors.New("fake: peer not found")
	}
	cp := make([]byte, len(payload))
	copy(cp, payload)
	select {
	case dst.ch <- fakePacket{from: c.addr, payload: cp}:
		return nil
	case <-dst.done:
		return net.ErrClosed
	case <-ctx.Done():
		return ctx.Err()
	}
}

func startUDPEcho(t *testing.T, counter *atomic.Int32) (string, func()) {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if counter != nil {
				counter.Add(1)
			}
			_, _ = pc.WriteTo(buf[:n], addr)
		}
	}()
	return pc.LocalAddr().String(), func() { _ = pc.Close() }
}

func TestTargetsLoopbackValidation(t *testing.T) {
	if err := ValidateLoopbackTarget("127.0.0.1:25565"); err != nil {
		t.Fatalf("expected valid loopback target: %v", err)
	}
	badTargets := []string{
		"",
		"0.0.0.0:25565",
		"192.168.1.10:25565",
		"10.199.0.2:25565",
		"localhost:25565",
		"[::1]:25565",
		"127.0.0.2:25565",
		"127.0.0.1:0",
		"127.0.0.1",
		"127.0.0.1:99999",
	}
	for _, addr := range badTargets {
		if _, err := NewService(Config{
			Targets:   map[string]string{"bad": addr},
			Authorize: func(string) bool { return true },
		}); err == nil {
			t.Errorf("TCP target %q must be rejected", addr)
		}
		if _, err := NewService(Config{
			UDPTargets: map[string]string{"bad": addr},
			Authorize:  func(string) bool { return true },
		}); err == nil {
			t.Errorf("UDP target %q must be rejected", addr)
		}
	}
	// SetTargets rejects invalid entries without mutating existing whitelist.
	svc, err := NewService(Config{
		Targets:   map[string]string{"ok": "127.0.0.1:9000"},
		Authorize: func(string) bool { return true },
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.SetTargets(map[string]string{"bad": "0.0.0.0:9000"}, nil); err == nil {
		t.Fatal("SetTargets must reject non-loopback target")
	}
	if got := svc.Status().TCPTargets; len(got) != 1 || got[0] != "ok" {
		t.Fatalf("whitelist mutated after failed SetTargets: %v", got)
	}
}

func TestRevokePeerTerminatesLiveStream(t *testing.T) {
	target, stop := startEcho(t)
	defer stop()
	var revoked atomic.Bool
	svc, err := NewService(Config{
		Targets:   map[string]string{"echo": target},
		Authorize: func(peer string) bool { return peer == "victim" && !revoked.Load() },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()
	mux := &pipeMux{handler: svc.HandleStream, peer: "victim"}
	stream, err := Client(context.Background(), mux, "victim", "echo")
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	_ = stream.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := stream.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(stream, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("initial echo failed: %q %v", buf, err)
	}
	// Revoke peer mid-session and confirm live stream terminates immediately.
	revoked.Store(true)
	if n := svc.RevokePeer("victim"); n != 1 {
		t.Fatalf("expected 1 terminated session, got %d", n)
	}
	if _, err := stream.Read(buf); err == nil {
		t.Fatal("expected live stream to be closed after revocation")
	}
	if svc.Status().RevokedTerminations != 1 {
		t.Fatalf("expected revoked_terminations=1, got %d", svc.Status().RevokedTerminations)
	}
}

func TestUDPForwardingEndToEndSizeCapAndRateLimit(t *testing.T) {
	var hits atomic.Int32
	udpTarget, stop := startUDPEcho(t, &hits)
	defer stop()

	hub := newFakeDatagramHub()
	dt := &fakeDatagramTransport{hub: hub}
	now := time.Now()
	var nowMu sync.Mutex
	clock := func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return now
	}

	svc, err := NewService(Config{
		UDPTargets:       map[string]string{"game": udpTarget},
		Authorize:        func(peer string) bool { return peer == "player-1" },
		Datagrams:        dt,
		DatagramBind:     "host-udp",
		MaxDatagramBytes: 64,
		UDPRateLimit:     5,
		Now:              clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()

	mux := &pipeMux{handler: svc.HandleStream, peer: "player-1"}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Unauthorized peer must be rejected.
	deniedMux := &pipeMux{handler: svc.HandleStream, peer: "stranger"}
	if _, err := OpenUDPSession(ctx, deniedMux, dt, "stranger", "game", "stranger-udp"); err == nil {
		t.Fatal("unauthorized peer must be rejected on UDP session")
	}
	// Unknown target must be rejected.
	if _, err := OpenUDPSession(ctx, mux, dt, "player-1", "missing", "p1-bad"); err == nil {
		t.Fatal("unknown UDP target must be rejected")
	}

	sess, err := OpenUDPSession(ctx, mux, dt, "player-1", "game", "p1-udp")
	if err != nil {
		t.Fatalf("open udp session: %v", err)
	}
	defer sess.Close()

	// 1) Normal round-trip works.
	want := []byte("hello-udp-world")
	if err := sess.Write(ctx, want); err != nil {
		t.Fatalf("udp write: %v", err)
	}
	recvBuf := make([]byte, 128)
	n, meta, err := sess.Read(ctx, recvBuf)
	if err != nil {
		t.Fatalf("udp read: %v", err)
	}
	if !bytes.Equal(recvBuf[:n], want) {
		t.Fatalf("udp echo mismatch: got %q want %q", recvBuf[:n], want)
	}
	if meta.Path.Type != transport.PathDirect {
		t.Fatalf("expected direct path metadata, got %q", meta.Path.Type)
	}

	// 2) Size cap enforced on both client write and host receive path.
	tooBig := bytes.Repeat([]byte("X"), 65)
	if err := sess.Write(ctx, tooBig); !errors.Is(err, transport.ErrDatagramTooLarge) {
		t.Fatalf("expected ErrDatagramTooLarge on write, got %v", err)
	}
	// Inject oversized raw frame directly to host socket; host must drop it.
	rawOversized := append([]byte{frameUDPData}, sess.sessionID[:]...)
	rawOversized = append(rawOversized, tooBig...)
	attackerConn, err := dt.ListenDatagram(ctx, "spoof-udp", 256)
	if err != nil {
		t.Fatal(err)
	}
	defer attackerConn.Close()
	beforeOversize := hits.Load()
	_ = attackerConn.WriteDatagram(ctx, "host-udp", rawOversized)
	// Also test spoofed sender with valid session ID is rejected (session locked to p1-udp).
	spoofFrame := append([]byte{frameUDPData}, sess.sessionID[:]...)
	spoofFrame = append(spoofFrame, []byte("spoof")...)
	_ = attackerConn.WriteDatagram(ctx, "host-udp", spoofFrame)
	time.Sleep(50 * time.Millisecond)
	if hits.Load() != beforeOversize {
		t.Fatalf("oversized or spoofed datagram reached local UDP target (before=%d after=%d)", beforeOversize, hits.Load())
	}

	// 3) Per-peer rate limit enforced (burst = max(rate, 20) = 20; we already used 1).
	beforeBurst := hits.Load()
	for i := 0; i < 40; i++ {
		if err := sess.Write(ctx, []byte("pkt")); err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(100 * time.Millisecond)
	gotHits := hits.Load() - beforeBurst
	if gotHits > 20 || gotHits == 0 {
		t.Fatalf("expected rate-limited delivery in (0,20], got %d", gotHits)
	}
}

func TestBroadcastRelayDedupNoLoopAndAuth(t *testing.T) {
	hub := newFakeDatagramHub()
	dt := &fakeDatagramTransport{hub: hub}
	now := time.Now()
	var nowMu sync.Mutex
	clock := func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		nowMu.Lock()
		now = now.Add(d)
		nowMu.Unlock()
	}

	allowed := map[string]bool{
		"peer-a": true,
		"peer-b": true,
		"peer-c": true,
	}
	var authMu sync.RWMutex
	authorize := func(id string) bool {
		authMu.RLock()
		defer authMu.RUnlock()
		return allowed[id]
	}

	var localMu sync.Mutex
	var localGot []string
	svc, err := NewService(Config{
		Authorize:    authorize,
		Datagrams:    dt,
		DatagramBind: "host-bcast",
		Now:          clock,
		BroadcastRelay: BroadcastRelayConfig{
			Enabled:      true,
			AllowedPorts: []uint16{27036, 445}, // 445 must still be hard-blocked!
			DedupWindow:  2 * time.Second,
			RatePerPeer:  3,
			OnBroadcast: func(src string, port uint16, payload []byte) {
				localMu.Lock()
				localGot = append(localGot, src+":"+string(payload))
				localMu.Unlock()
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := svc.StartDatagrams(ctx); err != nil {
		t.Fatal(err)
	}

	connA, _ := dt.ListenDatagram(ctx, "addr-a", 1500)
	connB, _ := dt.ListenDatagram(ctx, "addr-b", 1500)
	connC, _ := dt.ListenDatagram(ctx, "addr-c", 1500)
	connD, _ := dt.ListenDatagram(ctx, "addr-d", 1500) // unauthorized stranger
	defer connA.Close()
	defer connB.Close()
	defer connC.Close()
	defer connD.Close()

	if err := svc.AddBroadcastMember("peer-a", "addr-a"); err != nil {
		t.Fatal(err)
	}
	if err := svc.AddBroadcastMember("peer-b", "addr-b"); err != nil {
		t.Fatal(err)
	}
	if err := svc.AddBroadcastMember("peer-c", "addr-c"); err != nil {
		t.Fatal(err)
	}
	if err := svc.AddBroadcastMember("stranger", "addr-d"); err == nil {
		t.Fatal("unauthorized stranger must not be added to broadcast members")
	}

	// 1) Initial broadcast from peer-a reaches peer-b and peer-c, never peer-a or stranger.
	sent, err := svc.RelayBroadcast(ctx, "peer-a", 27036, []byte("room-1"))
	if err != nil || sent != 2 {
		t.Fatalf("expected 2 relayed packets, got sent=%d err=%v", sent, err)
	}
	readOne := func(c transport.DatagramConn, want bool) []byte {
		t.Helper()
		rctx, rcancel := context.WithTimeout(ctx, 80*time.Millisecond)
		defer rcancel()
		buf := make([]byte, 1500)
		n, _, err := c.ReadDatagram(rctx, buf)
		if want && err != nil {
			t.Fatalf("expected packet on %s: %v", c.LocalAddr(), err)
		}
		if !want && err == nil {
			t.Fatalf("unexpected packet on %s: %x", c.LocalAddr(), buf[:n])
		}
		return buf[:n]
	}
	pktB := readOne(connB, true)
	readOne(connC, true)
	readOne(connA, false)
	readOne(connD, false)

	flags, port, src, payload, ok := decodeBroadcastFrame(pktB)
	if !ok || flags&flagBroadcastRelayed == 0 || port != 27036 || src != "peer-a" || string(payload) != "room-1" {
		t.Fatalf("bad relayed frame: ok=%v flags=%d port=%d src=%q payload=%q", ok, flags, port, src, payload)
	}

	// 2) Duplicate broadcast within dedup window is dropped.
	sent, err = svc.RelayBroadcast(ctx, "peer-a", 27036, []byte("room-1"))
	if err != nil || sent != 0 {
		t.Fatalf("duplicate broadcast should be deduped, got sent=%d err=%v", sent, err)
	}
	if svc.Status().Broadcast.DroppedDedup != 1 {
		t.Fatalf("expected dropped_dedup=1, got %d", svc.Status().Broadcast.DroppedDedup)
	}

	// 3) Relayed packet re-sent back to host is NEVER re-relayed (no amplification loop).
	if err := connB.WriteDatagram(ctx, "host-bcast", pktB); err != nil {
		t.Fatal(err)
	}
	readOne(connC, false)
	readOne(connA, false)
	if svc.Status().Broadcast.DroppedNoLoop == 0 {
		t.Fatal("expected relayed broadcast to increment dropped_no_loop")
	}

	// 4) OS noise port (445) is hard-blocked even if listed in AllowedPorts.
	if sent, err := svc.RelayBroadcast(ctx, "peer-a", 445, []byte("smb")); err == nil || sent != 0 {
		t.Fatalf("port 445 must be hard-blocked, got sent=%d err=%v", sent, err)
	}
	// Non-allowlisted port is also blocked.
	if sent, err := svc.RelayBroadcast(ctx, "peer-a", 12345, []byte("other")); err == nil || sent != 0 {
		t.Fatalf("non-allowlisted port must be blocked, got sent=%d err=%v", sent, err)
	}

	// 5) After dedup window expires, rate limit still caps excess bursts.
	advance(3 * time.Second)
	sentCount := 0
	for _, msg := range []string{"r1", "r2", "r3", "r4", "r5"} {
		s, err := svc.RelayBroadcast(ctx, "peer-a", 27036, []byte(msg))
		if err != nil {
			t.Fatal(err)
		}
		if s > 0 {
			sentCount++
		}
	}
	if sentCount != 3 {
		t.Fatalf("expected rate limit of 3 bursts, got %d", sentCount)
	}
	if svc.Status().Broadcast.DroppedRate != 2 {
		t.Fatalf("expected dropped_rate=2, got %d", svc.Status().Broadcast.DroppedRate)
	}
	// Drain the 3 relayed packets from step 5 so step 7 checks only fresh traffic.
	for i := 0; i < 3; i++ {
		readOne(connB, true)
		readOne(connC, true)
	}

	// 6) Spoofed source peer ID from mismatched datagram address is dropped.
	spoofBcast, err := encodeBroadcastFrame(0, "peer-a", 27036, []byte("spoofed"))
	if err != nil {
		t.Fatal(err)
	}
	beforeAuth := svc.Status().Broadcast.DroppedAuth
	_ = connD.WriteDatagram(ctx, "host-bcast", spoofBcast)
	time.Sleep(50 * time.Millisecond)
	if svc.Status().Broadcast.DroppedAuth <= beforeAuth {
		t.Fatal("expected spoofed source peer broadcast to be dropped")
	}

	// 7) Revoking peer-b prevents it from receiving any subsequent broadcasts.
	authMu.Lock()
	allowed["peer-b"] = false
	authMu.Unlock()
	svc.RevokePeer("peer-b")
	advance(3 * time.Second)
	sent, err = svc.RelayBroadcast(ctx, "peer-a", 27036, []byte("after-revoke"))
	if err != nil || sent != 1 {
		t.Fatalf("expected only peer-c (1) to receive after peer-b revoked, got %d err=%v", sent, err)
	}
	readOne(connC, true)
	readOne(connB, false)
	readOne(connD, false)
}
