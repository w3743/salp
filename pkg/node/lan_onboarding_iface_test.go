package node

import (
	"net/netip"
	"testing"
)

func TestLANInterfaceTrackerSwitchAndPublicBlock(t *testing.T) {
	tr := NewLANInterfaceTracker()

	// 1. Wired private LAN starts eth0.
	eth := LANInterfaceInfo{Name: "eth0", Prefix: netip.MustParsePrefix("192.168.10.25/24"), Up: true}
	diff := tr.Update([]LANInterfaceInfo{eth})
	if len(diff.Stop) != 0 || len(diff.Start) != 1 || diff.Start[0].Name != "eth0" {
		t.Fatalf("expected start eth0, got %+v", diff)
	}
	if diff.Start[0].Prefix.String() != "192.168.10.0/24" {
		t.Fatalf("expected masked prefix, got %s", diff.Start[0].Prefix)
	}

	// 2. Same snapshot produces no duplicate start/stop.
	diff = tr.Update([]LANInterfaceInfo{eth})
	if len(diff.Start) != 0 || len(diff.Stop) != 0 {
		t.Fatalf("expected no-op diff, got %+v", diff)
	}

	// 3. Switch from wired eth0 to private Wi-Fi wlan0.
	wlan := LANInterfaceInfo{Name: "wlan0", Prefix: netip.MustParsePrefix("192.168.20.12/24"), Up: true}
	diff = tr.Update([]LANInterfaceInfo{wlan})
	if len(diff.Stop) != 1 || diff.Stop[0] != "eth0" || len(diff.Start) != 1 || diff.Start[0].Name != "wlan0" {
		t.Fatalf("expected stop eth0 / start wlan0, got %+v", diff)
	}

	// 4. Move wlan0 to a public network -> must stop broadcasting immediately.
	wlanPublic := LANInterfaceInfo{Name: "wlan0", Prefix: netip.MustParsePrefix("192.168.20.12/24"), Up: true, Public: true}
	diff = tr.Update([]LANInterfaceInfo{wlanPublic})
	if len(diff.Stop) != 1 || diff.Stop[0] != "wlan0" || len(diff.Start) != 0 {
		t.Fatalf("expected stop wlan0 on public network, got %+v", diff)
	}

	// 5. Reject non-private, loopback, link-local, and down interfaces.
	for _, bad := range []LANInterfaceInfo{
		{Name: "lo", Prefix: netip.MustParsePrefix("127.0.0.1/8"), Up: true},
		{Name: "wan0", Prefix: netip.MustParsePrefix("8.8.8.8/24"), Up: true},
		{Name: "apipa", Prefix: netip.MustParsePrefix("169.254.1.2/16"), Up: true},
		{Name: "down0", Prefix: netip.MustParsePrefix("10.0.0.2/24"), Up: false},
		{Name: "host32", Prefix: netip.MustParsePrefix("10.0.0.2/32"), Up: true},
	} {
		if AllowLANBroadcast(bad) {
			t.Fatalf("expected broadcast denied for %+v", bad)
		}
	}
}
