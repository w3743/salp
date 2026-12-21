package easytier

import (
	"context"
	"net/netip"
	"testing"

	"github.com/w3743/salp/pkg/transport"
)

func TestAdapterDatagramValidationAndUnstartedErrors(t *testing.T) {
	a := NewAdapter()
	ctx := context.Background()

	// Must satisfy optional DatagramTransport interface without leaking easytier types.
	var _ transport.DatagramTransport = a

	if _, err := a.ListenDatagram(ctx, "0.0.0.0:0", 0); err == nil {
		t.Fatal("unstarted adapter should reject ListenDatagram")
	}
	if _, err := a.PeerPath(ctx, "100.64.0.2"); err == nil {
		t.Fatal("unstarted adapter should reject PeerPath")
	}
	if _, err := a.ListenDatagram(ctx, "0.0.0.0:0", transport.MaxDatagramPayload+1); err == nil {
		t.Fatal("oversized maxPayload must be rejected")
	}
	if _, err := a.ListenDatagram(ctx, "[::]:0", 1400); err == nil {
		t.Fatal("IPv6 bind address must be rejected for udp4 ListenPacket")
	}
	if _, err := a.ListenDatagram(ctx, "bad-addr", 1400); err == nil {
		t.Fatal("invalid bind address must be rejected")
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := a.ListenDatagram(cancelled, "0.0.0.0:0", 1400); err == nil {
		t.Fatal("cancelled context must fail ListenDatagram")
	}
}

func TestParsePeerIPv4AndNormalizeUDPBindAddr(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want string
		ok   bool
	}{
		{"100.64.1.2", "100.64.1.2", true},
		{"100.64.1.2:27036", "100.64.1.2", true},
		{"deadbeef@100.64.1.2:8800", "100.64.1.2", true},
		{"not-an-ip", "", false},
		{"2001:db8::1", "", false},
	} {
		got, ok := parsePeerIPv4(tc.in)
		if ok != tc.ok || (ok && got != netip.MustParseAddr(tc.want)) {
			t.Errorf("parsePeerIPv4(%q) = (%v, %v), want (%s, %v)", tc.in, got, ok, tc.want, tc.ok)
		}
	}
	ap, err := normalizeUDPBindAddr("0.0.0.0:17999")
	if err != nil || ap.String() != "0.0.0.0:17999" {
		t.Fatalf("normalizeUDPBindAddr failed: %v %v", ap, err)
	}
}
