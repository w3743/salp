package node

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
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

func postDeviceCode(t *testing.T, d *Node, path, code string) int {
	t.Helper()
	body, err := json.Marshal(map[string]string{"device_code": code})
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("POST", "http://127.0.0.1"+path, strings.NewReader(string(body)))
	r.RemoteAddr = "127.0.0.1:10101"
	r.Header.Set("X-Salp-CSRF", d.csrf)
	w := httptest.NewRecorder()
	d.Handler().ServeHTTP(w, r)
	return w.Code
}

// TestWindowsLANOwnerRestartLive exercises the real Windows user sealer,
// desktop API and embedded transport. It never reuses a user profile.
func TestWindowsLANOwnerRestartLive(t *testing.T) {
	if os.Getenv("SALP_TEST_WINDOWS_OWNER_RESTART") != "1" {
		t.Skip("requires an interactive Windows profile and private LAN")
	}
	phase := os.Getenv("SALP_TEST_WINDOWS_OWNER_RESTART_PHASE")
	if phase == "" {
		// Parent: create phase in one subprocess, restore phase in another.
		tmpDir := t.TempDir()
		markerPath := filepath.Join(tmpDir, "owner-restart-marker")
		marker := t.Name() + "-parent"
		if err := os.WriteFile(markerPath, []byte(marker), 0600); err != nil {
			t.Fatal(err)
		}
		exe, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
		defer cancel()

		for _, testPhase := range []string{"create", "restore"} {
			cmd := exec.CommandContext(ctx, exe, "-test.run=^TestWindowsLANOwnerRestartLive$", "-test.v")
			cmd.Dir = tmpDir
			cmd.Env = append(os.Environ(),
				"SALP_TEST_WINDOWS_OWNER_RESTART=1",
				"SALP_TEST_WINDOWS_OWNER_RESTART_PHASE="+testPhase,
				"SALP_TEST_WINDOWS_OWNER_RESTART_MARKER="+marker,
			)
			output, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("%s phase failed: %v\n%s", testPhase, err, output)
			}
			t.Logf("%s phase passed", testPhase)
		}
		return
	}

	dataDir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	expectedMarker := os.Getenv("SALP_TEST_WINDOWS_OWNER_RESTART_MARKER")
	markerPath := filepath.Join(dataDir, "owner-restart-marker")
	savedMarker, err := os.ReadFile(markerPath)
	if err != nil {
		t.Fatalf("marker file missing: %v", err)
	}
	if string(savedMarker) != expectedMarker || expectedMarker == "" {
		t.Fatal("child does not run in parent tmpDir")
	}

	cfg := Config{Mode: "desktop", Role: "leaf", DataDir: dataDir, DisableStartupUpdate: true}

	switch phase {
	case "create":
		// Create phase: run original API steps, create disposable guest,
		// invite then revoke, save five expected values, close node.
		d, err := New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		for _, step := range []struct{ path, body string }{
			{"fabric", `{"lan":true}`}, {"create", `{"network_name":"Temporary LAN test"}`},
		} {
			r := httptest.NewRequest("POST", "http://127.0.0.1/api/network/"+step.path, strings.NewReader(step.body))
			r.RemoteAddr = "127.0.0.1:10101"
			r.Header.Set("X-Salp-CSRF", d.csrf)
			w := httptest.NewRecorder()
			d.Handler().ServeHTTP(w, r)
			if w.Code != 200 {
				t.Fatalf("%s returned %d: %s", step.path, w.Code, w.Body.String())
			}
		}
		if d.privateNet == nil || d.privateMux == nil || d.lanEndpoint == "" {
			t.Fatal("incomplete setup")
		}

		guest := testDevice(t)
		code, err := pairingCode(guest)
		if err != nil {
			t.Fatal(err)
		}
		if got := postDeviceCode(t, d, "/api/invite/create", code); got != 200 {
			t.Fatalf("invite returned %d", got)
		}
		if got := postDeviceCode(t, d, "/api/network/revoke", code); got != 200 {
			t.Fatalf("revoke returned %d", got)
		}

		values := []string{d.ident.PeerID, d.privateNet.ID, d.privateNet.Root, d.fabricIPv4, code}
		jsonPath := filepath.Join(dataDir, "owner-restart-values.json")
		f, err := os.Create(jsonPath)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if err := json.NewEncoder(f).Encode(values); err != nil {
			t.Fatal(err)
		}

		if err := d.Close(t.Context()); err != nil {
			t.Fatal(err)
		}
	case "restore":
		// Restore phase: read saved values, verify restoration, check that
		// the saved device code is rejected, a new code is accepted, and
		// invitation signing still works.
		jsonPath := filepath.Join(dataDir, "owner-restart-values.json")
		f, err := os.Open(jsonPath)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		var values []string
		if err := json.NewDecoder(f).Decode(&values); err != nil {
			t.Fatal(err)
		}
		if len(values) != 5 {
			t.Fatal("expected 5 values in json array")
		}
		peer, network, root, virtual, code := values[0], values[1], values[2], values[3], values[4]

		restored, err := New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		defer restored.Close(t.Context())
		n := restored.privateNet
		if n == nil || n.ID != network || n.Root != root || restored.ident.PeerID != peer || restored.fabricIPv4 != virtual || restored.privateMux == nil || restored.privateStartFailure != "" || restored.lanEndpoint == "" {
			t.Fatal("owner profile did not restore")
		}

		if got := postDeviceCode(t, restored, "/api/invite/create", code); got != 403 {
			t.Fatalf("revoked code returned %d, want 403", got)
		}
		if !restored.privateCRL.revokedDevice(code) {
			t.Fatal("revoked device not found in CRL")
		}

		freshGuest := testDevice(t)
		freshCode, err := pairingCode(freshGuest)
		if err != nil {
			t.Fatal(err)
		}
		if got := postDeviceCode(t, restored, "/api/invite/create", freshCode); got != 200 {
			t.Fatalf("fresh code returned %d", got)
		}

		inv, err := inviteDevice(*n, freshCode)
		if err != nil {
			t.Fatal(err)
		}
		member, err := readInvitation(freshGuest, inv, time.Now())
		if err != nil || member.ID != network || member.Root != root {
			t.Fatalf("restored invitation failed: %v", err)
		}
		t.Logf("%s owner restored and signed a fresh device invitation", restored.sealer.BackendName())
	default:
		t.Fatalf("unexpected phase %q", phase)
	}
}
