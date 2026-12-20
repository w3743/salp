package node

import (
	"context"
	"net"
	"net/netip"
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
