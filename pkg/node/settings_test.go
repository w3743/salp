package node

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDesktopSettingsBootstrapRequiresLocalConsole(t *testing.T) {
	d := &Node{cfg: Config{Mode: "desktop"}, csrf: "test-console-secret"}
	for _, c := range []struct {
		remote, origin, site, marker string
		want                         int
	}{
		{"127.0.0.1:12000", "", "same-origin", "1", 200},
		{"127.0.0.1:12000", "", "", "", 401},
		{"127.0.0.1:12000", "http://other.localhost", "cross-site", "1", 403},
		{"127.0.0.1:12000", "", "cross-site", "1", 403},
		{"192.0.2.1:12000", "", "same-origin", "1", 404},
	} {
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8848/api/settings", nil)
		req.RemoteAddr = c.remote
		req.Header.Set("Origin", c.origin)
		req.Header.Set("Sec-Fetch-Site", c.site)
		req.Header.Set("X-Salp-Console", c.marker)
		w := httptest.NewRecorder()
		d.Handler().ServeHTTP(w, req)
		if w.Code != c.want || strings.Contains(w.Body.String(), d.csrf) != (c.want == 200) {
			t.Fatal(c, w.Code, w.Body.String())
		}
	}
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8848/api/settings/autostart", strings.NewReader(`{"enabled":true}`))
	req.RemoteAddr = "127.0.0.1:12000"
	w := httptest.NewRecorder()
	d.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatal("write without CSRF was not denied", w.Code)
	}
}
