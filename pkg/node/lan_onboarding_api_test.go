package node

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"syscall"
	"testing"

	"github.com/w3743/salp/pkg/transport"
	"github.com/w3743/salp/pkg/transport/easytier"
)

func TestConfigureDesktopAutoListenHTTPPaths(t *testing.T) {
	orig := sharedFabricBackend
	t.Cleanup(func() { sharedFabricBackend = orig })

	// Non-desktop mode returns 409.
	nonDesktop := &Node{cfg: Config{Mode: "serve"}, ident: testDevice(t)}
	rr := httptest.NewRecorder()
	nonDesktop.handlePrivateNetwork(rr, httptest.NewRequest(http.MethodPost, "/api/network/autolisten", nil))
	if rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 for non-desktop mode, got %d body=%s", rr.Code, rr.Body.String())
	}

	// Already joined desktop remains configurable: restorePrivateNetwork is
	// eager, so a pre-join-only gate made autolisten one-shot per data dir.
	sharedFabricBackend = func() transport.OverlayBackend {
		return mockAutoListenBackend{start: func(_ context.Context, cfg transport.GlobalMeshConfig) error {
			if len(cfg.Listeners) == 1 && cfg.Listeners[0] == "tcp://0.0.0.0:11010" {
				return fmt.Errorf("bind tcp 0.0.0.0:11010: %w", syscall.EADDRINUSE)
			}
			return nil
		}}
	}
	joined := &Node{cfg: Config{Mode: "desktop"}, ident: testDevice(t), privateNet: &privateNetwork{}}
	rr = httptest.NewRecorder()
	joined.handlePrivateNetwork(rr, httptest.NewRequest(http.MethodPost, "/api/network/autolisten", nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 for already-joined desktop, got %d body=%s", rr.Code, rr.Body.String())
	}
	var joinedResp struct {
		Configured bool   `json:"configured"`
		ListenPort uint16 `json:"listen_port"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &joinedResp); err != nil {
		t.Fatalf("decode joined response: %v", err)
	}
	if !joinedResp.Configured || joinedResp.ListenPort != 11011 {
		t.Fatalf("unexpected joined response: %+v", joinedResp)
	}

	// Manual shared fabric (overlay mux up) still returns 409.
	manual := &Node{cfg: Config{Mode: "desktop"}, ident: testDevice(t), mux: &transport.Mux{}}
	rr = httptest.NewRecorder()
	manual.handlePrivateNetwork(rr, httptest.NewRequest(http.MethodPost, "/api/network/autolisten", nil))
	if rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 for manual shared fabric, got %d body=%s", rr.Code, rr.Body.String())
	}

	// Desktop fallback from 11010 (EADDRINUSE) to 11011 succeeds with 200.
	sharedFabricBackend = func() transport.OverlayBackend {
		return mockAutoListenBackend{start: func(_ context.Context, cfg transport.GlobalMeshConfig) error {
			if len(cfg.Listeners) == 1 && cfg.Listeners[0] == "tcp://0.0.0.0:11010" {
				return fmt.Errorf("bind tcp 0.0.0.0:11010: %w", syscall.EADDRINUSE)
			}
			return nil
		}}
	}
	desk := &Node{cfg: Config{Mode: "desktop"}, ident: testDevice(t)}
	rr = httptest.NewRecorder()
	desk.handlePrivateNetwork(rr, httptest.NewRequest(http.MethodPost, "/api/network/autolisten", nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on auto-listen fallback, got %d body=%s", rr.Code, rr.Body.String())
	}
	var okResp struct {
		Configured bool   `json:"configured"`
		ListenPort uint16 `json:"listen_port"`
		FabricIPv4 string `json:"fabric_ipv4"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &okResp); err != nil {
		t.Fatalf("decode ok response: %v", err)
	}
	if !okResp.Configured || okResp.ListenPort != 11011 || okResp.FabricIPv4 == "" {
		t.Fatalf("unexpected ok response: %+v", okResp)
	}

	// All candidate ports busy returns ports_exhausted error code.
	sharedFabricBackend = func() transport.OverlayBackend {
		return mockAutoListenBackend{start: func(_ context.Context, _ transport.GlobalMeshConfig) error {
			return fmt.Errorf("bind: %w", syscall.EADDRINUSE)
		}}
	}
	exhausted := &Node{cfg: Config{Mode: "desktop"}, ident: testDevice(t)}
	rr = httptest.NewRecorder()
	exhausted.handlePrivateNetwork(rr, httptest.NewRequest(http.MethodPost, "/api/network/autolisten", nil))
	if rr.Code != http.StatusServiceUnavailable || !strings.Contains(rr.Body.String(), "ports_exhausted") {
		t.Fatalf("expected 503 ports_exhausted failure, got code=%d body=%s", rr.Code, rr.Body.String())
	}

	// transport.ErrAddrInUse triggers fallback and enables ExclusiveListeners.
	var sawExclusive bool
	sharedFabricBackend = func() transport.OverlayBackend {
		return mockAutoListenBackend{start: func(_ context.Context, cfg transport.GlobalMeshConfig) error {
			if cfg.ExclusiveListeners {
				sawExclusive = true
			}
			if len(cfg.Listeners) == 1 && cfg.Listeners[0] == "tcp://0.0.0.0:11010" {
				return fmt.Errorf("easytier: status=-4: %w", transport.ErrAddrInUse)
			}
			return nil
		}}
	}
	deskExcl := &Node{cfg: Config{Mode: "desktop"}, ident: testDevice(t)}
	rr = httptest.NewRecorder()
	deskExcl.handlePrivateNetwork(rr, httptest.NewRequest(http.MethodPost, "/api/network/autolisten", nil))
	if rr.Code != http.StatusOK || !sawExclusive || deskExcl.fabricListenPort != 11011 {
		t.Fatalf("expected 200 with ExclusiveListeners=true and port 11011, got code=%d excl=%v port=%d body=%s",
			rr.Code, sawExclusive, deskExcl.fabricListenPort, rr.Body.String())
	}

	// Permission error aborts on first port and returns permission_denied.
	attempts := 0
	sharedFabricBackend = func() transport.OverlayBackend {
		return mockAutoListenBackend{start: func(_ context.Context, _ transport.GlobalMeshConfig) error {
			attempts++
			return errors.New("listen tcp 0.0.0.0:11010: bind: An attempt was made to access a socket in a way forbidden by its access permissions.")
		}}
	}
	permNode := &Node{cfg: Config{Mode: "desktop"}, ident: testDevice(t), fabricListenPort: 11010}
	rr = httptest.NewRecorder()
	permNode.handlePrivateNetwork(rr, httptest.NewRequest(http.MethodPost, "/api/network/autolisten", nil))
	if rr.Code != http.StatusServiceUnavailable || !strings.Contains(rr.Body.String(), "permission_denied") || attempts != 1 || permNode.fabricListenPort != 0 {
		t.Fatalf("expected 503 permission_denied after 1 attempt with cleared port, got code=%d attempts=%d port=%d body=%s",
			rr.Code, attempts, permNode.fabricListenPort, rr.Body.String())
	}

	// Unknown listener state aborts on first port and returns listen_state_unknown.
	attempts = 0
	sharedFabricBackend = func() transport.OverlayBackend {
		return mockAutoListenBackend{start: func(_ context.Context, _ transport.GlobalMeshConfig) error {
			attempts++
			return fmt.Errorf("not bound: %w", transport.ErrListenerStateUnknown)
		}}
	}
	unknownNode := &Node{cfg: Config{Mode: "desktop"}, ident: testDevice(t)}
	rr = httptest.NewRecorder()
	unknownNode.handlePrivateNetwork(rr, httptest.NewRequest(http.MethodPost, "/api/network/autolisten", nil))
	if rr.Code != http.StatusServiceUnavailable || !strings.Contains(rr.Body.String(), "listen_state_unknown") || attempts != 1 {
		t.Fatalf("expected 503 listen_state_unknown after 1 attempt, got code=%d attempts=%d body=%s",
			rr.Code, attempts, rr.Body.String())
	}

	// Manual sharedFabricConfig leaves ExclusiveListeners false.
	manualCfg, err := (Config{SharedFabricIPv4: "100.64.10.2", SharedFabricListen: true}).sharedFabricConfig()
	if err != nil {
		t.Fatalf("sharedFabricConfig: %v", err)
	}
	if manualCfg.ExclusiveListeners {
		t.Fatal("manual sharedFabricConfig must keep ExclusiveListeners false")
	}
}

func TestAutoListenRealSocketCoexistence(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping live socket auto-listen coexistence test in -short mode")
	}
	origBackend := sharedFabricBackend
	origPorts := DefaultAutoListenPorts
	sharedFabricBackend = func() transport.OverlayBackend { return easytier.NewAdapter() }
	t.Cleanup(func() {
		sharedFabricBackend = origBackend
		DefaultAutoListenPorts = origPorts
	})

	// Reserve 2 distinct free ports for deterministic testing without depending on 11010/11011.
	pickPort := func() uint16 {
		ln, err := net.Listen("tcp4", "0.0.0.0:0")
		if err != nil {
			t.Fatalf("pickPort: %v", err)
		}
		p := uint16(ln.Addr().(*net.TCPAddr).Port)
		_ = ln.Close()
		return p
	}
	p1 := pickPort()
	p2 := pickPort()
	for p2 == p1 {
		p2 = pickPort()
	}
	DefaultAutoListenPorts = []uint16{p1, p2}

	// Occupy p1 with a competing SO_REUSEADDR listener (on Windows, lanReuseAddrListenConfig sets SO_REUSEADDR).
	lc := lanTCPReuseAddrListenConfig()
	occ1, err := lc.Listen(context.Background(), "tcp4", fmt.Sprintf("0.0.0.0:%d", p1))
	if err != nil {
		t.Fatalf("occupy p1 (%d): %v", p1, err)
	}
	defer occ1.Close()

	// (a) p1 occupied, p2 free -> must land on p2 and report p2.
	n := &Node{cfg: Config{Mode: "desktop"}, ident: testDevice(t)}
	port, err := n.bootSharedFabricAutoListen(context.Background(), Config{SharedFabricIPv4: "100.64.252.1"})
	if err != nil {
		t.Fatalf("bootSharedFabricAutoListen fallback failed: %v", err)
	}
	if port != p2 || n.fabricListenPort != p2 {
		if n.stopFabric != nil {
			n.stopFabric()
		}
		t.Fatalf("expected fallback to %d, got port=%d fabricListenPort=%d", p2, port, n.fabricListenPort)
	}
	if n.stopFabric != nil {
		n.stopFabric()
	}

	// (b) All candidate ports occupied -> returns ErrAutoListenExhausted and leaves listen port 0.
	occ2, err := lc.Listen(context.Background(), "tcp4", fmt.Sprintf("0.0.0.0:%d", p2))
	if err != nil {
		t.Fatalf("occupy p2 (%d): %v", p2, err)
	}
	defer occ2.Close()

	n2 := &Node{cfg: Config{Mode: "desktop"}, ident: testDevice(t), fabricListenPort: p1}
	if _, err := n2.bootSharedFabricAutoListen(context.Background(), Config{SharedFabricIPv4: "100.64.252.2"}); !errors.Is(err, ErrAutoListenExhausted) {
		t.Fatalf("expected ErrAutoListenExhausted when all ports occupied, got %v", err)
	}
	if n2.fabricListenPort != 0 {
		t.Fatalf("expected fabricListenPort=0 on exhaustion, got %d", n2.fabricListenPort)
	}
}
