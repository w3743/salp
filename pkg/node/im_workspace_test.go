//go:build builtin_official_plugins

package node

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestIMWorkspaceOriginGuard(t *testing.T) {
	d := &Node{imWorkspace: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) })}
	h := d.secure(http.NotFoundHandler())
	for _, tc := range []struct {
		name, method, origin, remote, site, auth string
		want                                     int
	}{
		{"local read", "GET", "", "127.0.0.1:31999", "", "", 204},
		{"same-origin post", "POST", "http://im.salp.localhost:31998", "127.0.0.1:31999", "same-origin", "", 204},
		{"console origin", "POST", "http://console.salp.localhost:31998", "127.0.0.1:31999", "same-site", "", 403},
		{"missing origin", "POST", "", "127.0.0.1:31999", "", "", 403},
		{"cross-site read", "GET", "", "127.0.0.1:31999", "cross-site", "", 403},
		{"remote client", "GET", "", "192.0.2.1:31999", "", "", 403},
		{"agent bearer", "GET", "", "127.0.0.1:31999", "", "Bearer example", 403},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			req := httptest.NewRequest(tc.method, "http://im.salp.localhost:31998/api/bootstrap", strings.NewReader(""))
			req.RemoteAddr = tc.remote
			req.Header.Set("Origin", tc.origin)
			req.Header.Set("Sec-Fetch-Site", tc.site)
			req.Header.Set("Authorization", tc.auth)
			h.ServeHTTP(w, req)
			if w.Code != tc.want {
				t.Fatalf("got %d, want %d", w.Code, tc.want)
			}
		})
	}
}
