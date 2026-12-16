package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestStdioAgentDiscoveryAndCall(t *testing.T) {
	s := Server{
		Tools: func(context.Context) ([]Tool, error) {
			return []Tool{{Name: "salp_status", InputSchema: json.RawMessage(`{"type":"object"}`)}}, nil
		},
		Call: func(_ context.Context, name string, _ json.RawMessage) (any, error) {
			if name != "salp_status" {
				t.Fatalf("unauthorized invocation: %q", name)
			}
			return map[string]any{"role": "leaf"}, nil
		},
		Resources: func(context.Context) ([]Resource, error) {
			return []Resource{{URI: "salp://node/status", Name: "status", MIMEType: "application/json"}}, nil
		},
		Read: func(context.Context, string) (any, error) { return map[string]any{"role": "leaf"}, nil },
	}
	input := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"salp_status","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"salp_update_activate"}}`,
		`{"jsonrpc":"2.0","id":5,"method":"resources/read","params":{"uri":"salp://node/status"}}`,
	}, "\n")
	var out bytes.Buffer
	if err := s.ServeStdio(t.Context(), strings.NewReader(input), &out); err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(&out)
	for i, want := range []string{"2025-11-25", "salp_status", "leaf", "Tool unavailable", "leaf"} {
		var resp response
		if err := dec.Decode(&resp); err != nil {
			t.Fatal(err)
		}
		if string(resp.ID) != string(rune('1'+i)) {
			t.Fatalf("unexpected response ID: %s", resp.ID)
		}
		b, _ := json.Marshal(resp)
		if !strings.Contains(string(b), want) {
			t.Fatalf("expected %s in %s", want, b)
		}
	}
	if out.Len() != 0 || dec.More() {
		t.Fatal("unexpected protocol output")
	}
}

func TestHTTPBoundary(t *testing.T) {
	s := Server{}
	if _, err := s.HTTPHandler(""); err == nil {
		t.Fatal("accepted HTTP without token")
	}
	if err := s.ServeHTTP(t.Context(), "0.0.0.0:0", "secret"); err == nil {
		t.Fatal("accepted non-loopback bind")
	}
	h, err := s.HTTPHandler("secret")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, method, url, auth, origin, body string
		status                                int
	}{
		{"missing credential", "POST", "http://127.0.0.1/mcp", "", "", `{}`, 401},
		{"wrong credential", "POST", "http://127.0.0.1/mcp", "Bearer other", "", `{}`, 401},
		{"browser origin", "POST", "http://127.0.0.1/mcp", "Bearer secret", "https://example.com", `{}`, 403},
		{"nonlocal host", "POST", "http://example.com/mcp", "Bearer secret", "", `{}`, 403},
		{"no SSE", "GET", "http://127.0.0.1/mcp", "Bearer secret", "", `{}`, 405},
		{"request", "POST", "http://127.0.0.1/mcp", "Bearer secret", "", `{"jsonrpc":"2.0","id":"test","method":"ping"}`, 200},
		{"notification", "POST", "http://127.0.0.1/mcp", "Bearer secret", "", `{"jsonrpc":"2.0","method":"notifications/initialized"}`, 202},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(tc.method, tc.url, strings.NewReader(tc.body))
			r.Header.Set("Authorization", tc.auth)
			r.Header.Set("Origin", tc.origin)
			r.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != tc.status {
				t.Fatalf("status %d != %d: %s", w.Code, tc.status, w.Body)
			}
			if w.Code == http.StatusAccepted && w.Body.Len() != 0 {
				t.Fatal("notification has a response body")
			}
		})
	}
}
