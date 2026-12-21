package node

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"syscall"
	"testing"

	"github.com/w3743/salp/pkg/transport"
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

	// Already joined desktop returns 409.
	joined := &Node{cfg: Config{Mode: "desktop"}, ident: testDevice(t), privateNet: &privateNetwork{}}
	rr = httptest.NewRecorder()
	joined.handlePrivateNetwork(rr, httptest.NewRequest(http.MethodPost, "/api/network/autolisten", nil))
	if rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 for already-joined desktop, got %d body=%s", rr.Code, rr.Body.String())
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
}
