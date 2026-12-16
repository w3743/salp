package webui

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/w3743/salp/pkg/pluginhost/pb"
)

func TestShellMountsProxyAndBlocksRevokedOrSpoofedCSP(t *testing.T) {
	sh := NewShell("peer-123")
	if err := sh.Mount(MountedPlugin{
		PluginID:  "im",
		Name:      "Salp IM",
		Version:   "1.0.0",
		TrustTier: pb.TrustTier_TRUST_TIER_OFFICIAL,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Content-Security-Policy", "script-src 'unsafe-inline'")
			w.Header().Set("X-Frame-Options", "DENY")
			w.Header().Set("Set-Cookie", "plugin=1; Path=/")
			w.Header().Set("Refresh", "0; url=https://example.com")
			_, _ = io.WriteString(w, "<html><body><p>IM body</p></body></html>")
		}),
	}); err != nil {
		t.Fatal(err)
	}
	if err := sh.Mount(MountedPlugin{
		PluginID:    "evil",
		Name:        "Evil",
		TrustTier:   pb.TrustTier_TRUST_TIER_REVOKED,
		PublisherFP: "deadbeef",
		Handler:     http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "bad") }),
	}); err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodGet, "/p/im/", nil)
	rec := httptest.NewRecorder()
	sh.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	if got := rec.Header().Get("Content-Security-Policy"); !strings.Contains(got, "script-src 'none'") {
		t.Fatalf("host CSP overwritten: %q", got)
	}
	if got := rec.Header().Get("Content-Security-Policy"); !strings.Contains(got, "frame-ancestors 'self'") {
		t.Fatalf("plugin frame policy = %q", got)
	}
	if got := rec.Header().Values("X-Frame-Options"); len(got) != 1 || got[0] != "SAMEORIGIN" {
		t.Fatalf("plugin framing header = %q", got)
	}
	if rec.Header().Get("Set-Cookie") != "" || rec.Header().Get("Refresh") != "" {
		t.Fatal("plugin supplied a console cookie or refresh")
	}

	if rec.Header().Get("X-Salp-Trust-Tier") != "推荐" {
		t.Fatalf("trust header = %q", rec.Header().Get("X-Salp-Trust-Tier"))
	}
	if !strings.Contains(rec.Body.String(), "data-salp-host-banner") || !strings.Contains(rec.Body.String(), "IM body") {
		t.Fatalf("missing banner or body: %s", rec.Body.String())
	}

	revReq := httptest.NewRequest(http.MethodGet, "/p/evil/", nil)
	revRec := httptest.NewRecorder()
	sh.ServeHTTP(revRec, revReq)
	if revRec.Code != http.StatusForbidden {
		t.Fatalf("revoked plugin should return 403, got %d", revRec.Code)
	}
}
