package mcp

import (
	"context"
	"encoding/json"
	"testing"
)

func TestServerPermissionRevocationAndDefaultDevVersion(t *testing.T) {
	allowed := true
	callCount := 0
	srv := Server{
		Tools: func(context.Context) ([]Tool, error) {
			if !allowed {
				return nil, nil
			}
			return []Tool{{Name: "write_note", InputSchema: json.RawMessage(`{"type":"object"}`)}}, nil
		},
		Call: func(_ context.Context, name string, _ json.RawMessage) (any, error) {
			callCount++
			return map[string]any{"ok": true, "tool": name}, nil
		},
	}

	// Default version is humbly "dev".
	initResp := srv.dispatch(context.Background(), []byte(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}`))
	if initResp == nil || initResp.Error != nil {
		t.Fatalf("unexpected initialize error: %+v", initResp)
	}
	info := initResp.Result.(map[string]any)["serverInfo"].(map[string]string)
	if info["version"] != "dev" {
		t.Fatalf("expected default version 'dev', got %q", info["version"])
	}

	// Non-object arguments rejected before calling tool.
	badArgs := srv.dispatch(context.Background(), []byte(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"write_note","arguments":[1,2]}}`))
	if badArgs == nil || badArgs.Error == nil || badArgs.Error.Code != -32602 || callCount != 0 {
		t.Fatalf("expected -32602 for non-object args, got %+v calls=%d", badArgs, callCount)
	}

	// Allowed call succeeds.
	okResp := srv.dispatch(context.Background(), []byte(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"write_note","arguments":{"preview":true}}}`))
	if okResp == nil || okResp.Error != nil || callCount != 1 {
		t.Fatalf("expected allowed tool call to succeed, got %+v calls=%d", okResp, callCount)
	}

	// After revocation, call is blocked immediately without invoking Call.
	allowed = false
	revResp := srv.dispatch(context.Background(), []byte(`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"write_note","arguments":{}}}`))
	if revResp == nil || revResp.Error == nil || revResp.Error.Code != -32602 || callCount != 1 {
		t.Fatalf("expected revoked tool call to be rejected with -32602, got %+v calls=%d", revResp, callCount)
	}
}
