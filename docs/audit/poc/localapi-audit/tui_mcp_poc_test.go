//go:build auditpoc

// PoC for the LocalApiAudit slice: TUI terminal-escape sanitization of
// untrusted node/plugin strings, and the MCP HTTP auth surface.
//
// Run: go test ./poc/localapi-audit/ -run 'TestTUI|TestMCP' -v
package localapitest

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/w3743/salp/internal/tui"
	"github.com/w3743/salp/pkg/mcp"
)

// The TUI client must neutralize control characters (ANSI escapes, C0/C1,
// OSC, BEL) in every string coming from the node, so malicious plugin names,
// peer IDs, chat text or error messages cannot inject terminal control
// sequences or break the rendering.
func TestTUITerminalSanitization(t *testing.T) {
	evil := "\x1b[31mRED\x1b]0;window title\x07\x1b[2J\x1b(H\x00\x1f\x7f tail"
	node := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/status":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"peer_id":     evil,
				"device_name": "\x1b[1mBold\x1b[m",
				"public_peers": []any{map[string]any{
					"peer_id": "\x1b]52;c;ph3b\x07",
					"online":  true,
					"seen_at": 1,
					"account": evil,
				}},
			})
		case "/api/settings":
			_, _ = io.WriteString(w, `{"csrf":""}`)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(node.Close)

	c, err := tui.NewClient(node.URL, "")
	if err != nil {
		t.Fatal(err)
	}
	st, err := c.Status(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for name, s := range map[string]string{"peer_id": st.PeerID, "device_name": st.DeviceName} {
		if strings.ContainsRune(s, '\x1b') || strings.ContainsRune(s, 0) {
			t.Errorf("%s still contains escape/control chars: %q", name, s)
		}
	}
	if len(st.PublicPeers) != 1 {
		t.Fatalf("peers: %+v", st.PublicPeers)
	}
	p := st.PublicPeers[0]
	if strings.ContainsRune(p.PeerID, '\x1b') || strings.ContainsRune(p.AccountID, '\x1b') {
		t.Errorf("peer strings unsanitized: %q %q", p.PeerID, p.AccountID)
	}
	t.Logf("sanitized peer_id=%q device=%q peer.account=%q", st.PeerID, st.DeviceName, p.AccountID)

	// Error messages from the node must be sanitized too.
	errNode := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(500)
		_, _ = io.WriteString(w, "\x1b[31mserver exploded\x1b]0;x\x07\n")
	}))
	t.Cleanup(errNode.Close)
	c2, err := tui.NewClient(errNode.URL, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c2.Status(context.Background()); err == nil {
		t.Fatal("expected error")
	} else if strings.ContainsRune(err.Error(), '\x1b') {
		t.Errorf("error message unsanitized: %q", err.Error())
	} else {
		t.Logf("error sanitized: %q", err.Error())
	}
	_ = os.Stdout
}

// The MCP HTTP endpoint must reject: non-loopback hosts, missing/wrong
// bearer, Origin-bearing (browser) requests, non-POST, non-JSON.
func TestMCPHTTPSurface(t *testing.T) {
	// The MCP server package is reachable through agentcli; here we exercise
	// pkg/mcp directly with a trivial provider.
	dir := t.TempDir()
	tokenPath := dir + "/mcp-token"
	if err := os.WriteFile(tokenPath, []byte(strings.Repeat("k", 43)+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(tokenPath)
	if err != nil {
		t.Fatal(err)
	}
	mcpToken := strings.TrimSpace(string(raw))

	srv := newMCPTestServer(t, mcpToken)
	t.Cleanup(srv.Close)

	cases := []struct {
		name   string
		host   string
		hdrs   map[string]string
		method string
		body   string
		want   int
	}{
		{"loopback + token", "", map[string]string{"Authorization": "Bearer " + mcpToken, "Content-Type": "application/json"}, "POST", `{"jsonrpc":"2.0","id":1,"method":"ping"}`, 200},
		{"no token", "", nil, "POST", `{"jsonrpc":"2.0","id":1,"method":"ping"}`, 401},
		{"wrong token", "", map[string]string{"Authorization": "Bearer wrong"}, "POST", `{"jsonrpc":"2.0","id":1,"method":"ping"}`, 401},
		{"browser origin", "", map[string]string{"Authorization": "Bearer " + mcpToken, "Origin": "http://evil.example"}, "POST", `{"jsonrpc":"2.0","id":1,"method":"ping"}`, 403},
		{"rebound host, no origin", "evil.example:8849", map[string]string{"Authorization": "Bearer " + mcpToken}, "POST", `{"jsonrpc":"2.0","id":1,"method":"ping"}`, 403},
		{"localhost host", "localhost:8849", map[string]string{"Authorization": "Bearer " + mcpToken, "Content-Type": "application/json"}, "POST", `{"jsonrpc":"2.0","id":1,"method":"ping"}`, 200},
		{"GET", "", map[string]string{"Authorization": "Bearer " + mcpToken}, "GET", "", 405},
		{"non-json content type", "", map[string]string{"Authorization": "Bearer " + mcpToken, "Content-Type": "text/plain"}, "POST", `{}`, 415},
	}
	for _, c := range cases {
		req, err := http.NewRequest(c.method, srv.URL+"/mcp", strings.NewReader(c.body))
		if err != nil {
			t.Fatal(err)
		}
		for k, v := range c.hdrs {
			req.Header.Set(k, v)
		}
		if c.host != "" {
			req.Host = c.host
		}
		res, err := srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != c.want {
			t.Errorf("%s: got %d want %d", c.name, res.StatusCode, c.want)
		}
	}
}
func newMCPTestServer(t *testing.T, token string) *httptest.Server {
	t.Helper()
	srv := mcp.Server{
		Version: "poc",
		Tools: func(context.Context) ([]mcp.Tool, error) {
			return []mcp.Tool{{Name: "poc_tool", InputSchema: json.RawMessage(`{"type":"object"}`)}}, nil
		},
		Call: func(_ context.Context, n string, _ json.RawMessage) (any, error) {
			if n != "poc_tool" {
				return nil, errors.New("unknown")
			}
			return map[string]string{"ok": "true"}, nil
		},
	}
	h, err := srv.HTTPHandler(token)
	if err != nil {
		t.Fatal(err)
	}
	return httptest.NewServer(h)
}
