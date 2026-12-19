package discovery

import (
	"net/netip"
	"testing"
)

func TestLANProbeRound(t *testing.T) {
	a := netip.MustParsePrefix("192.168.1.2/24")
	b := netip.MustParsePrefix("192.168.1.3/24")
	p, err := NewLANProbe(a)
	if err != nil {
		t.Fatal(err)
	}
	q := p.Query()
	reply := LANReply(b, a.Addr(), q, 11011)
	if ep, ok := p.Candidate(b.Addr(), reply); !ok || ep != netip.AddrPortFrom(b.Addr(), 11011) {
		t.Fatal("lost actual source or port")
	}
	stale, err := NewLANProbe(a)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := stale.Candidate(b.Addr(), reply); ok {
		t.Fatal("accepted a different round")
	}
	for _, s := range []string{"192.168.1.2", "192.168.2.3", "192.168.1.0", "192.168.1.255", "127.0.0.1", "::1"} {
		if _, ok := p.Candidate(netip.MustParseAddr(s), reply); ok {
			t.Fatal(s)
		}
	}
	for i := 0; i < len(reply); i++ {
		if _, ok := p.Candidate(b.Addr(), reply[:i]); ok {
			t.Fatal("truncated reply")
		}
	}
	if _, ok := p.Candidate(b.Addr(), append(reply, 0)); ok {
		t.Fatal("trailing data")
	}
	reply[len(reply)-2] = 0
	if _, ok := p.Candidate(b.Addr(), reply); ok {
		t.Fatal("unexpected port")
	}
	q[3]++
	if LANReply(b, a.Addr(), q, 11011) != nil || LANReply(b, a.Addr(), p.Query(), 22) != nil || LANReply(b, b.Addr(), p.Query(), 11010) != nil {
		t.Fatal("answered invalid probe")
	}
}

func TestRejectOversizedPrivateSubnet(t *testing.T) {
	for _, prefix := range []string{"192.168.1.2/15", "192.168.1.2/8", "172.16.1.2/10"} {
		if _, err := NewLANProbe(netip.MustParsePrefix(prefix)); err == nil {
			t.Fatal(prefix)
		}
	}
}
