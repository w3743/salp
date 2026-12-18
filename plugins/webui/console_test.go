package webui

import (
	"compress/gzip"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/w3743/salp/pkg/pluginhost/pb"
)

func TestServeConsoleStrictCSPAndGzipSizeBudget(t *testing.T) {
	sh := NewShell("peer-console-1")
	totalGzip := 0

	for _, tc := range []struct {
		path string
		ct   string
		want string
	}{
		{"/", "text/html", "樽海鞘 Salp 控制台"},
		{"/assets/app.css", "text/css", "var(--pri)"},
		{"/_salp/theme.css", "text/css", "--pri:"},
		{"/assets/app.js", "application/javascript", "/api/fallback/recover"},
	} {
		req := httptest.NewRequest(http.MethodGet, tc.path, nil)
		req.Header.Set("Accept-Encoding", "gzip")
		rec := httptest.NewRecorder()
		sh.ServeConsole(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("%s status = %d", tc.path, rec.Code)
		}
		if !strings.Contains(rec.Header().Get("Content-Type"), tc.ct) {
			t.Fatalf("%s content-type = %q", tc.path, rec.Header().Get("Content-Type"))
		}
		csp := rec.Header().Get("Content-Security-Policy")
		if !strings.Contains(csp, "script-src 'self'") || strings.Contains(csp, "unsafe-inline") {
			t.Fatalf("%s CSP must disallow unsafe-inline: %q", tc.path, csp)
		}
		if !strings.Contains(csp, "frame-ancestors 'none'") {
			t.Fatalf("console must not be embeddable: %q", csp)
		}
		if rec.Header().Get("Content-Encoding") != "gzip" {
			t.Fatalf("%s expected gzip encoding", tc.path)
		}
		totalGzip += rec.Body.Len()

		zr, err := gzip.NewReader(rec.Body)
		if err != nil {
			t.Fatalf("%s gzip reader: %v", tc.path, err)
		}
		raw, err := io.ReadAll(zr)
		_ = zr.Close()
		if err != nil {
			t.Fatalf("%s gzip read: %v", tc.path, err)
		}
		if tc.path == "/" {
			for _, id := range []string{"nav-plugins", "mounted-list", "plugins-tbody", "view-app", "view-settings", "app-new-tab", "startup-enabled"} {
				if !strings.Contains(string(raw), `id="`+id+`"`) {
					t.Fatalf("console missing %s control", id)
				}
			}
		}
		if !strings.Contains(string(raw), tc.want) {
			t.Fatalf("%s decoded body missing %q", tc.path, tc.want)
		}
	}

	// Enforce strict transfer budget (< 12 KB gzipped for entire console).
	if totalGzip >= 12*1024 {
		t.Fatalf("console gzipped bundle too large: %d bytes (budget < 12288)", totalGzip)
	}

	// Unknown route must return 404.
	req404 := httptest.NewRequest(http.MethodGet, "/nonexistent", nil)
	rec404 := httptest.NewRecorder()
	sh.ServeConsole(rec404, req404)
	if rec404.Code != http.StatusNotFound {
		t.Fatalf("unknown route status = %d, want 404", rec404.Code)
	}
}

func TestServeMountedPlugins(t *testing.T) {
	sh := NewShell("peer-console-2")
	_ = sh.Mount(MountedPlugin{
		PluginID:    "ledger",
		Name:        "Salp Ledger",
		Version:     "1.0.0",
		TrustTier:   pb.TrustTier_TRUST_TIER_OFFICIAL,
		PublisherFP: "abcdef01",
		Handler:     http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}),
	})
	req := httptest.NewRequest(http.MethodGet, "/api/mounted-plugins", nil)
	rec := httptest.NewRecorder()
	sh.ServeMountedPlugins(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	var payload struct {
		Plugins []struct {
			PluginID string `json:"plugin_id"`
			Name     string `json:"name"`
		} `json:"plugins"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(payload.Plugins) != 1 || payload.Plugins[0].PluginID != "ledger" {
		t.Fatalf("unexpected plugins: %+v", payload.Plugins)
	}
}

func TestNetworkSetupAssetsAreLazyAndBounded(t *testing.T) {
	sh := NewShell("setup")
	total := 0
	for _, path := range []string{"/network/setup", "/assets/network.js"} {
		req := httptest.NewRequest("GET", path, nil)
		req.Header.Set("Accept-Encoding", "gzip")
		w := httptest.NewRecorder()
		sh.ServeConsole(w, req)
		if w.Code != http.StatusOK || w.Header().Get("Content-Encoding") != "gzip" ||
			strings.Contains(w.Header().Get("Content-Security-Policy"), "unsafe-inline") {
			t.Fatalf("invalid setup asset %s: status=%d headers=%v", path, w.Code, w.Header())
		}
		total += w.Body.Len()
	}
	if total >= 3<<10 {
		t.Fatalf("setup page and script exceed 3 KiB compressed: %d", total)
	}
}
