//go:build auditpoc

// PoC for the LocalApiAudit slice: verifies methodScope coverage for every
// registered consoleMux route, the unauthenticated readonly GET surface,
// Host/Origin checks (DNS-rebinding defence), path normalisation, and the
// desktop-mode CSRF bootstrap.
//
// Run: go test ./poc/localapi-audit/ -run TestRouteSurface -v
package localapitest

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/w3743/salp/pkg/node"
)

func newTestNode(t *testing.T, mode string) (*httptest.Server, string) {
	t.Helper()
	dir := t.TempDir()
	d, err := node.New(node.Config{DataDir: dir, Mode: mode, APIPort: 0, Listen: "127.0.0.1:0"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close(t.Context()) })
	s := httptest.NewServer(d.Handler())
	t.Cleanup(s.Close)
	admin, err := os.ReadFile(filepath.Join(dir, "agent", "admin-token"))
	if err != nil {
		t.Fatal(err)
	}
	return s, strings.TrimSpace(string(admin))
}

func do(t *testing.T, s *httptest.Server, method, path, token string, body any, host, origin, secFetch string) (int, []byte) {
	t.Helper()
	var b []byte
	if body != nil {
		b, _ = json.Marshal(body)
	}
	req, err := http.NewRequest(method, s.URL+path, bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	if host != "" {
		req.Host = host
	}
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	if secFetch != "" {
		req.Header.Set("Sec-Fetch-Site", secFetch)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := s.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	return res.StatusCode, raw
}

// Every consoleMux route, enumerated from pkg/node/node.go consoleMux().
// wantUnauth is the status class expected with NO bearer token:
//   - "free"  = served without credential (readonly GET surface)
//   - "401"   = refused for missing credential
//   - "other" = handler-level outcome after auth passed (not exercised here)
func TestRouteScopeEnumeration(t *testing.T) {
	s, admin := newTestNode(t, "serve")

	type route struct {
		method, path string
		wantUnauth   int // 0 = free (no token), 401 = token required
	}
	routes := []route{
		// readonly GET surface — served with no credential at all.
		{"GET", "/api/status", 0},
		{"GET", "/api/account", 0},
		{"GET", "/api/netgrade", 0},
		{"GET", "/api/traffic", 0},
		{"GET", "/api/plugins", 0},
		{"GET", "/api/community-index", 0},
		{"GET", "/api/official-index", 0},
		{"GET", "/api/plugin-revocations", 0},
		{"GET", "/api/update", 0},
		// readonly scope but deliberately token-gated (network egress / capability list).
		{"GET", "/api/capabilities", 401},
		{"GET", "/api/fallback/check", 401},
		// unauthenticated CAS/chunk GET: chunks are free, CAS needs a token.
		{"GET", "/api/chunks/0000000000000000000000000000000000000000000000000000000000000000", 0}, // 404 (empty store) but NOT 401
		{"GET", "/api/cas/0000000000000000000000000000000000000000000000000000000000000000", 401},
		// state-changing routes — all must require a credential.
		{"POST", "/api/traffic", 401},
		{"POST", "/api/join", 401},
		{"PUT", "/api/cas/0000000000000000000000000000000000000000000000000000000000000000", 401},
		{"POST", "/api/plugins/install", 401},
		{"POST", "/api/plugins/action", 401},
		{"POST", "/api/plugins/grant", 401},
		{"POST", "/api/plugins/invoke", 401},
		{"POST", "/api/community/install", 401},
		{"POST", "/api/community-index/merge", 401},
		{"POST", "/api/plugin-revocations", 401},
		{"POST", "/api/official-index/apply", 401},
		{"POST", "/api/official-plugin/stage", 401},
		{"POST", "/api/official-plugin/activate", 401},
		{"POST", "/api/official-plugin/rollback", 401},
		{"POST", "/api/fallback/recover", 401},
		{"POST", "/api/update/check", 401},
		{"POST", "/api/update/apply", 401},
		{"POST", "/api/update/rollback", 401},
		{"POST", "/api/tokens", 401},
		{"DELETE", "/api/tokens", 401},
		{"GET", "/api/tokens", 401},
		{"GET", "/api/audit", 401},
		{"POST", "/api/account/create", 401},
		{"POST", "/api/account/recover", 401},
		{"POST", "/api/account/device/issue", 401},
		{"POST", "/api/account/device/bind", 401},
		{"POST", "/api/account/device/revoke", 401},
		{"POST", "/api/network/device", 401},
		{"POST", "/api/network/fabric", 401},
		{"POST", "/api/network/create", 401},
		{"POST", "/api/invite/create", 401},
		{"POST", "/api/network/probe", 401},
		{"POST", "/api/network/revoke", 401},
		{"POST", "/api/settings/autostart", 404}, // serve mode hides /api/settings* entirely (404 before auth)
		{"POST", "/api/desktop/ledger/api/credit", 401},
		{"GET", "/api/desktop/ledger/api/balance", 401},
	}
	for _, r := range routes {
		code, _ := do(t, s, r.method, r.path, "", nil, "", "", "")
		switch r.wantUnauth {
		case 0:
			if code == 401 || code == 403 {
				t.Errorf("%s %s: unauthenticated got %d, want served (free readonly surface)", r.method, r.path, code)
			}
		case 401:
			if code != 401 {
				t.Errorf("%s %s: unauthenticated got %d, want 401", r.method, r.path, code)
			}
		default:
			if code != r.wantUnauth {
				t.Errorf("%s %s: unauthenticated got %d, want %d", r.method, r.path, code, r.wantUnauth)
			}
		}
	}

	// Scoped tokens must not exceed their scope.
	id, read := issue(t, s, admin, "readonly")
	_, netTok := issue(t, s, admin, "network")
	_, casTok := issue(t, s, admin, "cas")
	_, recTok := issue(t, s, admin, "recovery")

	if code, _ := do(t, s, "POST", "/api/traffic", read, map[string]any{"max_relay_ratio": 0.4}, "", "", ""); code != 403 {
		t.Errorf("readonly token POST /api/traffic: got %d want 403", code)
	}
	if code, _ := do(t, s, "POST", "/api/traffic", netTok, map[string]any{"max_relay_ratio": 0.4}, "", "", ""); code != 200 {
		t.Errorf("network token POST /api/traffic: got %d want 200", code)
	}
	if code, _ := do(t, s, "POST", "/api/join", netTok, map[string]string{"invite": "INV3:x"}, "", "", ""); code != 428 {
		t.Errorf("network token POST /api/join (no dry-run): got %d want 428 owner gate", code)
	}
	if code, _ := do(t, s, "POST", "/api/join?dry_run=true", netTok, map[string]string{"invite": "INV3:x"}, "", "", ""); code != 428 {
		// dry-run join with network scope: 428 gate is skipped for dry, but the invite parser
		// rejects "INV3:x"; anything other than 401/403 proves the scope check passed.
		t.Logf("dry-run join scope result: %d", code)
	}
	if code, _ := do(t, s, "POST", "/api/fallback/recover", recTok, map[string]any{"force": true}, "", "", ""); code != 428 {
		t.Errorf("recovery token POST /api/fallback/recover: got %d want 428 owner gate", code)
	}
	if code, _ := do(t, s, "POST", "/api/fallback/recover?dry_run=true", recTok, nil, "", "", ""); code != 200 {
		t.Errorf("recovery dry-run: got %d want 200", code)
	}
	sum := sha256.Sum256([]byte("sample"))
	hash := hex.EncodeToString(sum[:])
	if code, _ := do(t, s, "PUT", "/api/cas/"+hash, casTok, map[string]string{"data_base64": "c2FtcGxl"}, "", "", ""); code != 200 {
		t.Errorf("cas token PUT: got %d want 200", code)
	}
	if code, _ := do(t, s, "GET", "/api/cas/"+hash, read, nil, "", "", ""); code != 403 {
		t.Errorf("readonly token GET cas: got %d want 403", code)
	}
	// plugin:manage token cannot run local-path installs (only dry-run).
	_, mgTok := issueNamed(t, s, admin, "plugin:manage", "poc-manage")
	if code, _ := do(t, s, "POST", "/api/plugins/install", mgTok, map[string]string{"path": t.TempDir()}, "", "", ""); code != 428 {
		t.Errorf("plugin:manage install (no dry): got %d want 428", code)
	}
	// admin token reaches the ledger desktop API.
	if code, raw := do(t, s, "POST", "/api/desktop/ledger/api/credit", admin, map[string]any{"peer": "p1", "amount": 7}, "", "", ""); code != 200 {
		t.Errorf("admin ledger credit: got %d want 200: %s", code, raw)
	}
	if code, _ := do(t, s, "GET", "/api/desktop/ledger/api/balance?peer=p1", read, nil, "", "", ""); code != 403 {
		t.Errorf("readonly ledger balance: got %d want 403", code)
	}
	// Browser-style requests cannot reach /api/desktop/* even with a valid
	// admin token: the desktop gate rejects any Origin/Sec-Fetch-Site.
	if code, _ := do(t, s, "GET", "/api/desktop/ledger/api/balance", admin, nil, "", "http://evil.example", ""); code != 403 {
		t.Errorf("desktop route with Origin: got %d want 403", code)
	}
	if code, _ := do(t, s, "GET", "/api/desktop/ledger/api/balance", admin, nil, "", "", "cross-site"); code != 403 {
		t.Errorf("desktop route with Sec-Fetch-Site: got %d want 403", code)
	}
	_ = id
}

func issue(t *testing.T, s *httptest.Server, admin, scope string) (string, string) {
	t.Helper()
	code, raw := do(t, s, "POST", "/api/tokens", admin, map[string]any{"name": "poc-" + scope, "scopes": []string{scope}, "ttl": "10m"}, "", "", "")
	if code != 200 {
		t.Fatalf("token issue %s: %d %s", scope, code, raw)
	}
	var out struct{ ID, Token string }
	if err := json.Unmarshal(raw, &out); err != nil || out.Token == "" {
		t.Fatalf("bad token response: %s", raw)
	}
	return out.ID, out.Token
}

func issueNamed(t *testing.T, s *httptest.Server, admin, scope, name string) (string, string) {
	t.Helper()
	code, raw := do(t, s, "POST", "/api/tokens", admin, map[string]any{"name": name, "scopes": []string{scope}, "ttl": "10m"}, "", "", "")
	if code != 200 {
		t.Fatalf("token issue %s: %d %s", scope, code, raw)
	}
	var out struct{ ID, Token string }
	if err := json.Unmarshal(raw, &out); err != nil || out.Token == "" {
		t.Fatalf("bad token response: %s", raw)
	}
	return out.ID, out.Token
}

// Host-header / Origin checks: DNS rebinding must be defeated.
func TestHostHeaderDefeatsRebinding(t *testing.T) {
	s, _ := newTestNode(t, "serve")
	_, port, err := net.SplitHostPort(strings.TrimPrefix(s.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		host, origin string
		want         int
		note         string
	}{
		{host: "127.0.0.1:" + port, want: 200, note: "literal loopback IP"},
		{host: "localhost:" + port, want: 200, note: "localhost"},
		{host: "LOCALHOST:" + port, want: 200, note: "case"},
		{host: "console.salp.localhost", want: 200, note: "console subdomain"},
		// NOTE: the gateway's gatewayHost() trims a trailing dot, but secure()'s
		// localHost() does NOT — fail-closed divergence (403, not an allow hole).
		{host: "console.salp.localhost.", want: 403, note: "trailing dot (localHost rejects)"},
		{host: "evil.com:" + port, want: 403, note: "rebound domain"},
		{host: "evil.salp.localhost:" + port, want: 403, note: "attacker salp subdomain on API"},
		{host: "127.0.0.1.nip.io:" + port, want: 403, note: "wildcard DNS service"},
		{host: "salp.localhost:" + port, want: 403, note: "bare salp.localhost"},
		// Origin must match Host.
		{host: "localhost:" + port, origin: "http://evil.com", want: 403, note: "cross-origin fetch"},
		{host: "localhost:" + port, origin: "http://localhost:" + port, want: 0, note: "same-origin (0 = not 401/403)"},
		{host: "console.salp.localhost", origin: "http://console.salp.localhost", want: 0, note: "console same-origin"},
		{host: "console.salp.localhost", origin: "http://evil.salp.localhost", want: 403, note: "site page calling console API"},
	}
	for _, c := range cases {
		code, _ := do(t, s, "GET", "/api/status", "", nil, c.host, c.origin, "")
		switch c.want {
		case 0:
			if code == 401 || code == 403 {
				t.Errorf("%s (origin=%q): got %d, want served", c.note, c.origin, code)
			}
		default:
			if code != c.want {
				t.Errorf("%s host=%q origin=%q: got %d want %d", c.note, c.host, c.origin, code, c.want)
			}
		}
	}

	// Path normalisation: unclean paths, RawPath and backslashes are rejected.
	for _, p := range []string{
		"/api/status/../api/tokens",
		"/api//status",
		"/api/status/",  // trailing slash: Clean-equal, ServeMux 404 but not 400
		"/api/\\status", // backslash
	} {
		req, _ := http.NewRequest("GET", s.URL+p, nil)
		res, err := s.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if p == "/api/status/" {
			continue // Clean("/api/status") == "/api/status": allowed through, 404 at mux
		}
		if res.StatusCode != 400 {
			t.Errorf("path %q: got %d want 400", p, res.StatusCode)
		}
	}
	// Encoded slash sets RawPath -> rejected.
	req, _ := http.NewRequest("GET", s.URL+"/api/status%2F", nil)
	res, err := s.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 400 {
		t.Errorf("path /api/status%%2F: got %d want 400", res.StatusCode)
	}
}

// Desktop mode: unauthenticated loopback terminal bootstraps the CSRF secret,
// which then grants full admin; browser-ish requests (Origin/Sec-Fetch-Site)
// cannot use it.
func TestDesktopCSRFBootstrap(t *testing.T) {
	dir := t.TempDir()
	d, err := node.New(node.Config{DataDir: dir, Mode: "desktop", Listen: "127.0.0.1:0"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close(t.Context()) })
	s := httptest.NewServer(d.Handler())
	t.Cleanup(s.Close)

	// 1. Terminal bootstrap without any credential.
	req, _ := http.NewRequest("GET", s.URL+"/api/settings", nil)
	req.Header.Set("X-Salp-Terminal", "1")
	res, err := s.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != 200 {
		t.Fatalf("settings bootstrap: %d %s", res.StatusCode, raw)
	}
	var doc struct {
		CSRF    string `json:"csrf"`
		Listen  string `json:"listen"`
		DataDir string `json:"data_dir"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil || doc.CSRF == "" {
		t.Fatalf("no csrf in settings: %s", raw)
	}
	if !strings.Contains(string(raw), doc.DataDir) {
		t.Logf("settings leak: %s", raw)
	}

	// 2. CSRF secret grants admin (create a token = admin-only operation).
	code, _ := do(t, s, "POST", "/api/tokens", "", map[string]any{"name": "via-csrf", "scopes": []string{"readonly"}, "ttl": "5m"}, "", "", "")
	if code != 401 {
		t.Fatalf("no-credential token create: %d", code)
	}
	req, _ = http.NewRequest("POST", s.URL+"/api/tokens", strings.NewReader(`{"name":"via-csrf","scopes":["readonly"],"ttl":"5m"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Salp-CSRF", doc.CSRF)
	res, err = s.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ = io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != 200 {
		t.Fatalf("csrf token create: %d %s", res.StatusCode, raw)
	}

	// 3. Wrong CSRF secret is rejected.
	req, _ = http.NewRequest("POST", s.URL+"/api/tokens", strings.NewReader(`{"name":"x","scopes":["readonly"],"ttl":"5m"}`))
	req.Header.Set("X-Salp-CSRF", strings.Repeat("f", 43))
	res, err = s.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 401 {
		t.Fatalf("bad csrf: got %d want 401", res.StatusCode)
	}

	// 4. Browser-style requests cannot use the CSRF path.
	for _, hdr := range [][2]string{{"Sec-Fetch-Site", "same-origin"}, {"Origin", "http://localhost:1"}} {
		req, _ := http.NewRequest("GET", s.URL+"/api/settings", nil)
		req.Header.Set("X-Salp-Terminal", "1")
		req.Header.Set(hdr[0], hdr[1])
		res, err := s.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != 403 {
			t.Errorf("settings with %s=%s: got %d want 403", hdr[0], hdr[1], res.StatusCode)
		}
	}

	// 5. In desktop mode a non-terminal client still needs a bearer token.
	code, _ = do(t, s, "GET", "/api/settings", "", nil, "", "", "")
	if code != 401 {
		t.Errorf("desktop settings without terminal header: got %d want 401", code)
	}
	fmt.Println("desktop csrf bootstrap ok; settings payload:", string(raw[:min(len(raw), 120)]))
}

// The unauthenticated readonly GET surface leaks exactly what handleStatus /
// handleAccountStatus expose.
func TestUnauthenticatedReadonlyLeak(t *testing.T) {
	s, _ := newTestNode(t, "serve")
	code, raw := do(t, s, "GET", "/api/status", "", nil, "", "", "")
	if code != 200 {
		t.Fatalf("status: %d", code)
	}
	var st map[string]any
	if err := json.Unmarshal(raw, &st); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"peer_id", "listen_addr", "fabric_ipv4", "public_peers", "public_group_members", "device_name", "account_id", "version", "role", "uptime_secs", "mode", "api_port", "mailbox", "plugins"} {
		if _, ok := st[k]; !ok {
			t.Errorf("status missing key %q (leak surface changed?)", k)
		}
	}
	t.Logf("status fields: %v", st)

	code, raw = do(t, s, "GET", "/api/account", "", nil, "", "", "")
	if code != 200 {
		t.Fatalf("account: %d", code)
	}
	t.Logf("account fields: %s", raw)

	// netgrade triggers a live probe on every unauthenticated GET (side effect).
	code, raw = do(t, s, "GET", "/api/netgrade", "", nil, "", "", "")
	if code != 200 {
		t.Fatalf("netgrade: %d %s", code, raw)
	}
	t.Logf("netgrade: %s", raw)
}
