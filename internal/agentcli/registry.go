package agentcli

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"math"
	"strconv"
	"strings"
	"time"
)

type command struct {
	Name         string         `json:"name"`
	Usage        string         `json:"usage"`
	Scope        string         `json:"scope,omitempty"`
	Risk         string         `json:"risk"`
	DryRun       bool           `json:"supports_dry_run"`
	Input        map[string]any `json:"input_schema"`
	method, path string
	names        []string
	prepare      func([]string) (string, any, error)
}

func object(props map[string]any, required ...string) map[string]any {
	if props == nil {
		props = map[string]any{}
	}
	result := map[string]any{"type": "object", "properties": props, "additionalProperties": false}
	if len(required) > 0 {
		result["required"] = required
	}
	return result
}
func str() map[string]any { return map[string]any{"type": "string", "minLength": 1} }

func registry() []command {
	reads := []command{
		{Name: "schema", Usage: "schema", Risk: "read", Input: object(nil)},
		{Name: "version", Usage: "version", Risk: "read", Input: object(nil)},
	}
	for _, a := range [][3]string{
		{"status", "/api/status", "readonly"}, {"netgrade", "/api/netgrade", "readonly"},
		{"traffic", "/api/traffic", "readonly"}, {"capabilities", "/api/capabilities", "readonly"},
		{"fallback-check", "/api/fallback/check", "readonly"}, {"plugin.list", "/api/plugins", "readonly"}, {"token.list", "/api/tokens", "admin"},
		{"audit", "/api/audit", "admin"},
	} {
		reads = append(reads, command{Name: a[0], Usage: strings.ReplaceAll(a[0], ".", " "), Scope: a[2], Risk: "read", Input: object(nil), method: "GET", path: a[1]})
	}
	out := append(reads,
		command{Name: "traffic.set-ratio", Usage: "traffic set-ratio <ratio>", Scope: "network", Risk: "write", DryRun: true, Input: object(map[string]any{"ratio": map[string]any{"type": "number", "minimum": 0.05, "maximum": 0.80}}, "ratio"), method: "POST", path: "/api/traffic", names: []string{"ratio"}, prepare: func(a []string) (string, any, error) {
			f, e := strconv.ParseFloat(a[0], 64)
			if e != nil || math.IsNaN(f) || f < .05 || f > .8 {
				return "", nil, errors.New("ratio must be in 0.05..0.80")
			}
			return "", map[string]any{"max_relay_ratio": f}, nil
		}},
		command{Name: "join", Usage: "join <invite>", Scope: "network", Risk: "write", DryRun: true, Input: object(map[string]any{"invite": str()}, "invite"), method: "POST", path: "/api/join", names: []string{"invite"}, prepare: func(a []string) (string, any, error) {
			if !strings.HasPrefix(a[0], "INV3:") && !strings.HasPrefix(a[0], "INV4:") {
				return "", nil, errors.New("expected INV3: or INV4: invite")
			}
			return "", map[string]string{"invite": a[0]}, nil
		}},
		command{Name: "plugin.install", Usage: "plugin install <path>", Scope: "plugin:manage", Risk: "write", DryRun: true, Input: object(map[string]any{"path": str()}, "path"), method: "POST", path: "/api/plugins/install", names: []string{"path"}, prepare: field("path")},
		command{Name: "plugin.invoke", Usage: "plugin invoke <id> <tool> <json-object>", Scope: "plugin:invoke", Risk: "write", Input: object(map[string]any{"id": str(), "tool": str(), "arguments": map[string]any{"type": "object"}}, "id", "tool", "arguments"), method: "POST", path: "/api/plugins/invoke", names: []string{"id", "tool", "arguments"}, prepare: invoke},
		command{Name: "update", Usage: "update [--fallback]", Scope: "recovery", Risk: "high-risk", DryRun: true, Input: object(map[string]any{"force": map[string]any{"type": "boolean"}}), method: "POST", path: "/api/fallback/recover"},
		command{Name: "token.revoke", Usage: "token revoke <id>", Scope: "admin", Risk: "write", Input: object(map[string]any{"id": str()}, "id"), method: "DELETE", path: "/api/tokens", names: []string{"id"}, prepare: field("id")},
		command{Name: "token.create", Usage: "token create --name NAME --scope SCOPE[,SCOPE] --ttl DURATION", Scope: "admin", Risk: "write", Input: object(map[string]any{"name": str(), "scope": str(), "ttl": str()}, "name", "scope", "ttl"), method: "POST", path: "/api/tokens"},
		command{Name: "cas.get", Usage: "cas get <sha256>", Scope: "cas", Risk: "read", Input: object(map[string]any{"sha256": str()}, "sha256"), method: "GET", path: "/api/cas/", names: []string{"sha256"}, prepare: casPayload},
		command{Name: "cas.put", Usage: "cas put <sha256> <data-base64>", Scope: "cas", Risk: "write", Input: object(map[string]any{"sha256": str(), "data_base64": str()}, "sha256", "data_base64"), method: "PUT", path: "/api/cas/", names: []string{"sha256", "data_base64"}, prepare: casPayload},
	)
	for _, action := range []string{"enable", "disable", "start", "stop", "remove"} {
		out = append(out, command{Name: "plugin." + action, Usage: "plugin " + action + " <id>", Scope: "plugin:manage", Risk: "write", DryRun: true, Input: object(map[string]any{"id": str()}, "id"), method: "POST", path: "/api/plugins/action", names: []string{"id"}, prepare: func(a []string) (string, any, error) { return "", map[string]string{"id": a[0], "action": action}, nil }})
	}
	return out
}
func field(key string) func([]string) (string, any, error) {
	return func(a []string) (string, any, error) { return "", map[string]string{key: a[0]}, nil }
}
func casPayload(a []string) (string, any, error) {
	raw, err := hex.DecodeString(a[0])
	if err != nil || len(raw) != 32 {
		return "", nil, errors.New("expected a 64-digit SHA-256 hex digest")
	}
	if len(a) == 1 {
		return strings.ToLower(a[0]), nil, nil
	}
	if _, err := base64.StdEncoding.DecodeString(a[1]); err != nil {
		return "", nil, errors.New("data must be standard base64")
	}
	return strings.ToLower(a[0]), map[string]string{"data_base64": a[1]}, nil
}
func tokenPayload(k map[string]string) (any, error) {
	if strings.TrimSpace(k["name"]) == "" || k["scope"] == "" || k["ttl"] == "" {
		return nil, errors.New("token create requires --name, --scope and --ttl")
	}
	d, err := time.ParseDuration(k["ttl"])
	if err != nil || d <= 0 {
		return nil, errors.New("token TTL must be a positive duration")
	}
	scopes := strings.Split(k["scope"], ",")
	for i, v := range scopes {
		scopes[i] = strings.TrimSpace(v)
		if scopes[i] == "" {
			return nil, errors.New("empty scope")
		}
	}
	return map[string]any{"name": k["name"], "scopes": scopes, "ttl": k["ttl"]}, nil
}
