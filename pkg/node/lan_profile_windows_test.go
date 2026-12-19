package node

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestWindowsLANProfileLive(t *testing.T) {
	if os.Getenv("SALP_TEST_WINDOWS_LAN") != "1" {
		t.Skip("requires an active private physical LAN")
	}
	links, err := desktopLANLinks(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	addr, err := selectDesktopLAN(links)
	if err != nil {
		t.Fatalf("selection from %d eligible interfaces: %v", len(links), err)
	}
	if !addr.Addr().IsPrivate() || !addr.Addr().Is4() {
		t.Fatal("expected private IPv4")
	}
	t.Logf("selected private IPv4 from %d eligible interfaces", len(links))
}

// Run only on a test LAN. Never reuse a desktop identity or edit firewall rules.
func TestWindowsLANListenerLive(t *testing.T) {
	if os.Getenv("SALP_TEST_WINDOWS_LISTEN") != "1" {
		t.Skip("requires an isolated test LAN")
	}
	d := &Node{cfg: Config{Mode: "desktop"}}
	cfg := fabricSettings{LAN: true, IPv4: "100.64.71.1"}.apply(d.cfg)
	fabric, err := cfg.sharedFabricConfig()
	if err != nil {
		t.Fatal(err)
	}
	d.privateMu.Lock()
	err = d.startConfiguredFabric(t.Context(), fabric, true)
	d.privateMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	defer d.stopFabric()
	ep, err := netip.ParseAddrPort(d.lanEndpoint)
	if err != nil || !ep.Addr().IsPrivate() || ep.Port() < 11010 || ep.Port() > 11012 {
		t.Fatalf("invalid LAN endpoint: %v", err)
	}
	t.Logf("active LAN port %d", ep.Port())
	conn, err := net.DialTimeout("tcp4", ep.String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
}

func TestWindowsNodeInit(t *testing.T) {
	cfg := Config{Mode: "desktop", Role: "leaf", DataDir: t.TempDir(), DisableStartupUpdate: true}
	if _, err := openAgentAuth(cfg.DataDir); err != nil {
		t.Fatalf("open agent: %v", err)
	}
	seal, err := nodeSealer(cfg)
	if err != nil {
		t.Fatalf("init sealer: %v", err)
	}
	_, probeErr := seal.Seal(t.Context(), "probe", []byte("test"))
	n, err := New(cfg)
	if n != nil {
		defer n.Close(t.Context())
	}
	if errors.Is(probeErr, syscall.ERROR_ACCESS_DENIED) {
		if n != nil || !errors.Is(err, syscall.ERROR_ACCESS_DENIED) || !strings.Contains(err.Error(), "DPAPI CryptProtectData") {
			t.Fatalf("expected a DPAPI session error, got %v", err)
		}
		t.Log("DPAPI unavailable in this session, node correctly refused initialization")
		return
	}
	if probeErr != nil || err != nil {
		t.Fatalf("probe=%v node=%v", probeErr, err)
	}
}
