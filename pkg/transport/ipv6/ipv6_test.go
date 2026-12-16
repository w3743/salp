package ipv6

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/w3743/salp/pkg/transport"
)

func TestPCPMapRequestAndResponseCodec(t *testing.T) {
	localIP := net.ParseIP("2408:8207:abcd:1234::55")
	var nonce [12]byte
	_, _ = rand.Read(nonce[:])

	// Spin up a mock local PCP router socket on UDP loopback
	gwConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer gwConn.Close()

	deletedCh := make(chan uint32, 1)
	go func() {
		buf := make([]byte, 128)
		for i := 0; i < 2; i++ {
			n, cli, rErr := gwConn.ReadFromUDP(buf)
			if rErr != nil || n < pcpPacketSize {
				return
			}
			lifetime := binary.BigEndian.Uint32(buf[4:8])
			if i == 1 {
				deletedCh <- lifetime
				return
			}
			resp := make([]byte, pcpPacketSize)
			resp[0] = pcpVersion2
			resp[1] = 0x80 | pcpOpcodeMap
			resp[3] = 0 // SUCCESS
			binary.BigEndian.PutUint32(resp[4:8], lifetime)
			copy(resp[24:36], buf[24:36]) // echo nonce
			binary.BigEndian.PutUint16(resp[42:44], binary.BigEndian.Uint16(buf[42:44]))
			_, _ = gwConn.WriteToUDP(resp, cli)
		}
	}()

	cleanup, err := RequestIPv6Pinhole(context.Background(), gwConn.LocalAddr().String(), localIP, 18800, 10*time.Minute)
	if err != nil {
		t.Fatalf("RequestIPv6Pinhole failed: %v", err)
	}
	cleanup()
	select {
	case delLife := <-deletedCh:
		if delLife != 0 {
			t.Fatalf("expected cleanup delete lifetime=0, got %d", delLife)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for PCP pinhole delete request")
	}
}

func TestCoordinateSimultaneousPunch(t *testing.T) {
	connA, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer connA.Close()
	connB, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer connB.Close()

	token := []byte("shared-rendezvous-punch-secret-32b")
	addrA := connA.LocalAddr().(*net.UDPAddr)
	addrB := connB.LocalAddr().(*net.UDPAddr)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	var wg sync.WaitGroup
	var errA, errB error
	var gotFromA, gotFromB *net.UDPAddr
	wg.Add(2)
	go func() {
		defer wg.Done()
		gotFromA, errA = CoordinateSimultaneousPunch(ctx, connA, addrB, token, "peer-A", "peer-B")
	}()
	go func() {
		defer wg.Done()
		gotFromB, errB = CoordinateSimultaneousPunch(ctx, connB, addrA, token, "peer-B", "peer-A")
	}()
	wg.Wait()

	if errA != nil || errB != nil {
		t.Fatalf("simultaneous punch failed: errA=%v errB=%v", errA, errB)
	}
	if gotFromA.Port != addrB.Port || gotFromB.Port != addrA.Port {
		t.Fatalf("unexpected punched endpoints: A->%v B->%v", gotFromA, gotFromB)
	}
}

func TestWatchIPv6AddressChangesDetectsPrefixRotation(t *testing.T) {
	var mu sync.Mutex
	currentCIDR := "2408:8207:1111::1/64"
	listFn := func() ([]net.Addr, error) {
		mu.Lock()
		c := currentCIDR
		mu.Unlock()
		ip, ipNet, _ := net.ParseCIDR(c)
		ipNet.IP = ip
		return []net.Addr{ipNet}, nil
	}

	changes := make(chan string, 4)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go WatchIPv6AddressChanges(ctx, 20*time.Millisecond, listFn, func(addrs []net.IPAddr) {
		if len(addrs) > 0 {
			changes <- addrs[0].IP.String()
		}
	})

	if first := <-changes; first != "2408:8207:1111::1" {
		t.Fatalf("unexpected initial IPv6 address: %s", first)
	}
	mu.Lock()
	currentCIDR = "2408:8207:2222::9/64" // simulate PPPoE re-dial /64 prefix rotation
	mu.Unlock()

	select {
	case rotated := <-changes:
		if rotated != "2408:8207:2222::9" {
			t.Fatalf("unexpected rotated IPv6 address: %s", rotated)
		}
	case <-time.After(time.Second):
		t.Fatal("prefix rotation was not detected")
	}
}

type memPipeMux struct {
	mu       sync.Mutex
	handlers map[string]transport.StreamHandler
}

type pipeStream struct {
	net.Conn
	proto string
	peer  string
}

func (p *pipeStream) ProtocolID() string { return p.proto }
func (p *pipeStream) PeerID() string     { return p.peer }

func (m *memPipeMux) RegisterProtocol(protocolID string, h transport.StreamHandler) error {
	m.mu.Lock()
	if m.handlers == nil {
		m.handlers = make(map[string]transport.StreamHandler)
	}
	m.handlers[protocolID] = h
	m.mu.Unlock()
	return nil
}

func (m *memPipeMux) UnregisterProtocol(protocolID string) {
	m.mu.Lock()
	delete(m.handlers, protocolID)
	m.mu.Unlock()
}

func (m *memPipeMux) OpenStream(ctx context.Context, peerID string, protocolID string) (transport.Stream, error) {
	m.mu.Lock()
	h := m.handlers[protocolID]
	m.mu.Unlock()
	c1, c2 := net.Pipe()
	go func() {
		_ = h(ctx, &pipeStream{Conn: c2, proto: protocolID, peer: "ipv4-island-client"})
	}()
	return &pipeStream{Conn: c1, proto: protocolID, peer: peerID}, nil
}

func (m *memPipeMux) Close() error { return nil }

func TestDualStackBridgeFerriesIPv4IslandToIPv6Target(t *testing.T) {
	ctx := context.Background()
	mux := &memPipeMux{}

	// Mock IPv6 destination service using an in-memory net.Pipe
	err := ServeDualStackBridge(ctx, mux, func(_ context.Context, targetAddr string) (net.Conn, error) {
		if targetAddr != "[2408:8207:abcd::88]:18800" {
			t.Fatalf("unexpected targetAddr %s", targetAddr)
		}
		clientSide, serverSide := net.Pipe()
		go func() {
			defer serverSide.Close()
			buf := make([]byte, 64)
			n, rErr := serverSide.Read(buf)
			if rErr == nil {
				_, _ = serverSide.Write(append([]byte("ipv6-echo:"), buf[:n]...))
			}
		}()
		return clientSide, nil
	}, "[2408:8207:abcd::88]:18800")
	if err != nil {
		t.Fatal(err)
	}

	conn, err := DialViaDualStackBridge(ctx, mux, "dualstack-edge-1", "[2408:8207:abcd::88]:18800")
	if err != nil {
		t.Fatalf("DialViaDualStackBridge failed: %v", err)
	}
	defer conn.Close()

	if _, err := conn.Write([]byte("hello-from-ipv4-island")); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 64)
	n, err := io.ReadAtLeast(conn, reply, len("ipv6-echo:hello-from-ipv4-island"))
	if err != nil {
		t.Fatal(err)
	}
	if string(reply[:n]) != "ipv6-echo:hello-from-ipv4-island" {
		t.Fatalf("unexpected bridged response: %q", string(reply[:n]))
	}
}

func TestPunchPacketPrivacyAndAuthentication(t *testing.T) {
	token := []byte("test-random-session-token")
	peer := "peer-from-verified-session"
	a := BuildPunchPacket(punchReq, token, peer)
	b := BuildPunchPacket(punchReq, token, peer)
	c := BuildPunchPacket(punchAck, token, "short")
	if len(a) == 0 || len(a) != len(c) || string(a) == string(b) || strings.Contains(string(a), peer) || strings.Contains(string(a), "SPUNCH1") {
		t.Fatal("punch envelope not randomized and fixed-size")
	}
	if kind, id, ok := VerifyPunchPacket(a, token); !ok || kind != punchReq || id != peer {
		t.Fatal("invalid roundtrip")
	}
	a[len(a)-1] ^= 1
	if _, _, ok := VerifyPunchPacket(a, token); ok {
		t.Fatal("accepted changed packet")
	}
}
