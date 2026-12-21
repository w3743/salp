package node

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestIsPrivateLANIPv4(t *testing.T) {
	cases := []struct {
		addr string
		want bool
	}{
		{"192.168.1.10", true},
		{"10.0.0.5", true},
		{"172.16.4.2", true},
		{"127.0.0.1", false},
		{"8.8.8.8", false},
		{"169.254.1.2", false},
		{"224.0.0.1", false},
		{"0.0.0.0", false},
	}
	for _, tc := range cases {
		got := isPrivateLANIPv4(netip.MustParseAddr(tc.addr))
		if got != tc.want {
			t.Errorf("isPrivateLANIPv4(%s) = %v, want %v", tc.addr, got, tc.want)
		}
	}
}

func TestServeLANOnboardUDPLoopback(t *testing.T) {
	recvConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP recv: %v", err)
	}
	defer recvConn.Close()

	sendConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP send: %v", err)
	}
	defer sendConn.Close()

	reg := NewLANOnboardRegistry("self-node")
	subnet := netip.MustParsePrefix("127.0.0.0/8")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- serveLANOnboardUDP(ctx, recvConn, "lo0", subnet, reg, time.Now)
	}()

	// Send garbage packet first: loop must survive and ignore it.
	if _, err := sendConn.WriteToUDP([]byte("not-json"), recvConn.LocalAddr().(*net.UDPAddr)); err != nil {
		t.Fatalf("write garbage: %v", err)
	}
	// Send valid beacon.
	now := time.Now()
	if err := sendLANOnboardBeacon(sendConn, recvConn.LocalAddr().(*net.UDPAddr), LANOnboardBeacon{
		CandidateID: "peer-udp",
		Label:       "Study-ARM64",
		Port:        11011,
		SentAt:      now.Unix(),
	}); err != nil {
		t.Fatalf("sendLANOnboardBeacon: %v", err)
	}

	// Wait briefly for candidate ingestion.
	deadline := time.Now().Add(2 * time.Second)
	var cands []LANOnboardCandidate
	for time.Now().Before(deadline) {
		cands = reg.Candidates(time.Now())
		if len(cands) == 1 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if len(cands) != 1 || cands[0].CandidateID != "peer-udp" || cands[0].Addr != "127.0.0.1:11011" {
		t.Fatalf("expected peer-udp candidate on 127.0.0.1:11011, got %+v", cands)
	}

	cancel()
	if err := <-done; err != nil {
		t.Fatalf("serveLANOnboardUDP exited with error: %v", err)
	}
}

func TestStartLANOnboardPresenceLoopAndExpiry(t *testing.T) {
	recvConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP recv: %v", err)
	}
	sendConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		_ = recvConn.Close()
		t.Fatalf("ListenUDP send: %v", err)
	}

	var baseUnix atomic.Int64
	baseTime := time.Now()
	baseUnix.Store(baseTime.Unix())
	nowFn := func() time.Time { return time.Unix(baseUnix.Load(), 0) }

	recvReg := NewLANOnboardRegistry("node-b")
	sendReg := NewLANOnboardRegistry("node-a")
	subnet := netip.MustParsePrefix("127.0.0.0/8")
	resolveLoopback := func(src netip.Addr) (string, netip.Prefix, bool) {
		if subnet.Contains(src.Unmap()) {
			return "lo0", subnet, true
		}
		return "", netip.Prefix{}, false
	}

	var boundPort atomic.Uint32
	notifyCh := make(chan struct{}, 1)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Receiver node: never broadcasts (beaconFn returns false).
	startLANOnboardPresenceLoop(
		ctx,
		recvConn,
		nil,
		resolveLoopback,
		nil,
		50*time.Millisecond,
		nil,
		recvReg,
		nowFn,
	)

	// Sender node: suppresses beacons until boundPort is set.
	recvAddr := recvConn.LocalAddr().(*net.UDPAddr)
	startLANOnboardPresenceLoop(
		ctx,
		sendConn,
		func() []*net.UDPAddr { return []*net.UDPAddr{recvAddr} },
		resolveLoopback,
		func(now time.Time) (LANOnboardBeacon, bool) {
			p := uint16(boundPort.Load())
			if p == 0 {
				return LANOnboardBeacon{}, false
			}
			return LANOnboardBeacon{
				Kind:        LANOnboardKind,
				Version:     LANOnboardVersion,
				CandidateID: "node-a",
				Label:       "Host-A",
				Port:        p,
				SentAt:      now.Unix(),
			}, true
		},
		50*time.Millisecond,
		notifyCh,
		sendReg,
		nowFn,
	)

	// Before the listener is bound, no beacons should arrive.
	time.Sleep(150 * time.Millisecond)
	if cands := recvReg.Candidates(nowFn()); len(cands) != 0 {
		t.Fatalf("expected no candidates before listener bound, got %+v", cands)
	}

	// Simulate listener binding on fallback port 11011 and trigger immediate announce.
	boundPort.Store(11011)
	notifyCh <- struct{}{}

	deadline := time.Now().Add(2 * time.Second)
	var cands []LANOnboardCandidate
	for time.Now().Before(deadline) {
		cands = recvReg.Candidates(nowFn())
		if len(cands) == 1 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if len(cands) != 1 || cands[0].CandidateID != "node-a" || cands[0].Port != 11011 || cands[0].Addr != "127.0.0.1:11011" {
		t.Fatalf("expected node-a candidate on 127.0.0.1:11011, got %+v", cands)
	}

	// Stop sending and verify expired/stale candidates are pruned after TTL.
	boundPort.Store(0)
	time.Sleep(100 * time.Millisecond)
	if pruned := recvReg.Candidates(nowFn().Add(lanOnboardTTL + time.Second)); len(pruned) != 0 {
		t.Fatalf("expected stale candidates to prune after TTL, got %+v", pruned)
	}
}

func TestBuildLANOnboardBeaconGating(t *testing.T) {
	n := &Node{ident: testDevice(t)}

	// No fabric / no bound port -> suppressed.
	if _, ok := n.buildLANOnboardBeacon(time.Now()); ok {
		t.Fatal("expected beacon suppressed without fabric")
	}
	n.fabric = mockAutoListenBackend{}
	if _, ok := n.buildLANOnboardBeacon(time.Now()); ok {
		t.Fatal("expected beacon suppressed with listen port 0")
	}
	n.fabricListenPort = 22
	if _, ok := n.buildLANOnboardBeacon(time.Now()); ok {
		t.Fatal("expected beacon suppressed for disallowed port")
	}

	// Bound on valid auto-listen port -> publishes exact port and peer ID.
	n.fabricListenPort = 11012
	b, ok := n.buildLANOnboardBeacon(time.Now())
	if !ok {
		t.Fatal("expected beacon enabled when fabric is bound on 11012")
	}
	if b.Kind != LANOnboardKind || b.Version != LANOnboardVersion || b.CandidateID != n.ident.PeerID || b.Port != 11012 {
		t.Fatalf("unexpected beacon: %+v", b)
	}
	if _, err := EncodeLANOnboardBeacon(b); err != nil {
		t.Fatalf("built beacon must pass EncodeLANOnboardBeacon: %v", err)
	}

	// Closing node suppresses beacons.
	n.closing = true
	if _, ok := n.buildLANOnboardBeacon(time.Now()); ok {
		t.Fatal("expected beacon suppressed while closing")
	}
}

func TestStartLANOnboardLoopDisabledByEnv(t *testing.T) {
	t.Setenv("SALP_DISABLE_LAN_DISCOVERY", "1")
	n := &Node{ident: testDevice(t)}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	n.startLANOnboardLoop(ctx)
	if n.lanOnboardConn != nil {
		_ = n.lanOnboardConn.Close()
		t.Fatal("expected no UDP socket opened when SALP_DISABLE_LAN_DISCOVERY=1")
	}
}

func TestMatchLANOnboardIfaceAndTargets(t *testing.T) {
	ifaces := []lanOnboardIface{
		{
			Name:      "eth-wide",
			Addr:      netip.MustParseAddr("10.0.1.5"),
			Prefix:    netip.MustParsePrefix("10.0.0.0/16"),
			Broadcast: netip.MustParseAddr("10.0.255.255"),
		},
		{
			Name:      "wlan-narrow",
			Addr:      netip.MustParseAddr("10.0.1.5"),
			Prefix:    netip.MustParsePrefix("10.0.1.0/24"),
			Broadcast: netip.MustParseAddr("10.0.1.255"),
		},
		{
			Name:      "home",
			Addr:      netip.MustParseAddr("192.168.5.37"),
			Prefix:    netip.MustParsePrefix("192.168.5.0/24"),
			Broadcast: netip.MustParseAddr("192.168.5.255"),
		},
	}

	// Longest prefix wins on overlap.
	name, prefix, ok := matchLANOnboardIface(netip.MustParseAddr("10.0.1.42"), ifaces)
	if !ok || name != "wlan-narrow" || prefix.String() != "10.0.1.0/24" {
		t.Fatalf("expected wlan-narrow /24 match, got name=%q prefix=%v ok=%v", name, prefix, ok)
	}
	// Cross-subnet sender rejected.
	if _, _, ok := matchLANOnboardIface(netip.MustParseAddr("192.168.6.10"), ifaces); ok {
		t.Fatal("expected cross-subnet address to be rejected")
	}
	// Targets use directed subnet broadcast addresses on LANOnboardUDPPort.
	targets := lanOnboardBroadcastTargets(ifaces, LANOnboardUDPPort)
	if len(targets) != 3 || targets[2].String() != "192.168.5.255:17914" {
		t.Fatalf("unexpected broadcast targets: %+v", targets)
	}
}

func TestTruncateUTF8(t *testing.T) {
	long := strings.Repeat("桌", 30) // 90 bytes
	got := truncateUTF8(long, 64)
	if len(got) > 64 || len(got) != 63 {
		t.Fatalf("expected 63-byte UTF-8-aligned truncation, got len=%d (%q)", len(got), got)
	}
}
