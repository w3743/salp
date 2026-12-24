package agentcli

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"github.com/w3743/salp/pkg/mcp"
	"io"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"time"
)

type mcpClient struct {
	base, token string
	http        http.Client
}

func (c *mcpClient) call(ctx context.Context, method, path string, b any) (json.RawMessage, error) {
	var reader io.Reader
	if b != nil {
		raw, err := json.Marshal(b)
		if err != nil {
			return nil, err
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, reader)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	if b != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := c.http.Do(req)
	if err != nil {
		return nil, errors.New("local node unavailable")
	}
	defer res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		_, f := httpFault(res.StatusCode, "required")
		return nil, errors.New(f.Code + ": " + f.Message)
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, 768<<10))
	if err != nil || !json.Valid(raw) {
		return nil, errors.New("invalid node response")
	}
	return json.RawMessage(raw), nil
}

type dynamicTool struct {
	Name        string          `json:"name"`
	ID          string          `json:"id"`
	Tool        string          `json:"tool"`
	Description string          `json:"description"`
	Schema      json.RawMessage `json:"input_schema"`
}
type mcpCapabilities struct {
	Scopes []string      `json:"scopes"`
	Tools  []dynamicTool `json:"plugin_tools"`
}

func (c *mcpClient) caps(ctx context.Context) (mcpCapabilities, error) {
	var cap mcpCapabilities
	raw, err := c.call(ctx, "GET", "/api/capabilities", nil)
	if err != nil {
		return cap, err
	}
	err = json.Unmarshal(raw, &cap)
	return cap, err
}
func (cap mcpCapabilities) allows(scope string) bool {
	for _, s := range cap.Scopes {
		if s == "admin" || s == scope {
			return true
		}
	}
	return false
}
func (cap mcpCapabilities) mayInvoke() bool {
	if cap.allows("plugin:invoke") {
		return true
	}
	for _, s := range cap.Scopes {
		if strings.HasPrefix(s, "plugin:invoke:") {
			return true
		}
	}
	return false
}

type coreTool struct{ name, cmd, desc string }

var coreTools = []coreTool{
	{"salp_status", "status", "Get local node status"},
	{"salp_netgrade", "netgrade", "Assess local IPv6 connectivity"},
	{"salp_traffic_get", "traffic", "Read relay policy and traffic"},
	{"salp_traffic_set_ratio", "traffic.set-ratio", "Set relay policy, or preview with dry_run"},
	{"salp_cas_put", "cas.put", "Store a local content-addressed block"},
	{"salp_cas_get", "cas.get", "Read a local content-addressed block"},
	{"salp_plugin_list", "plugin.list", "List installed plugins and their trust tiers"},
	{"salp_plugin_invoke", "plugin.invoke", "Invoke an explicitly authorized signed WASM JSON tool"},
	{"salp_fallback_check", "fallback-check", "Check configured signed recovery manifests without writing"},
}

func (c *mcpClient) server() mcp.Server {
	byName := map[string]command{}
	for _, cmd := range registry() {
		byName[cmd.Name] = cmd
	}
	return mcp.Server{
		Version: Version,
		Tools: func(ctx context.Context) ([]mcp.Tool, error) {
			cap, err := c.caps(ctx)
			if err != nil {
				return nil, err
			}
			tools := []mcp.Tool{}
			for _, t := range coreTools {
				cmd := byName[t.cmd]
				if !cap.allows(cmd.Scope) && !(cmd.Scope == "plugin:invoke" && cap.mayInvoke()) {
					continue
				}
				schema := cmd.Input
				if cmd.DryRun {
					raw, _ := json.Marshal(schema)
					schema = map[string]any{}
					_ = json.Unmarshal(raw, &schema)
					if props, ok := schema["properties"].(map[string]any); ok {
						props["dry_run"] = map[string]string{"type": "boolean"}
					}
				}
				raw, _ := json.Marshal(schema)
				tools = append(tools, mcp.Tool{Name: t.name, Description: t.desc, InputSchema: raw})
			}
			for _, t := range cap.Tools {
				tools = append(tools, mcp.Tool{Name: t.Name, Description: t.Description, InputSchema: t.Schema})
			}
			return tools, nil
		},
		Call: func(ctx context.Context, n string, args json.RawMessage) (any, error) {
			for _, t := range coreTools {
				if t.name != n {
					continue
				}
				cmd := byName[t.cmd]
				path := cmd.path
				if cmd.prepare == nil {
					return c.call(ctx, cmd.method, path, nil)
				}
				var keys map[string]json.RawMessage
				if err := json.Unmarshal(args, &keys); err != nil {
					return nil, errors.New("invalid arguments")
				}
				var a []string
				for _, k := range cmd.names {
					raw, ok := keys[k]
					if !ok {
						return nil, fmt.Errorf("missing %s", k)
					}
					delete(keys, k)
					var s string
					if len(raw) > 0 && raw[0] == '"' {
						if json.Unmarshal(raw, &s) != nil {
							return nil, errors.New("invalid string argument")
						}
					} else {
						s = string(raw)
					}
					a = append(a, s)
				}
				tail, body, err := cmd.prepare(a)
				if err != nil {
					return nil, errors.New("invalid arguments")
				}
				path += tail
				if v, ok := keys["dry_run"]; ok && cmd.DryRun {
					var dry bool
					if json.Unmarshal(v, &dry) != nil {
						return nil, errors.New("invalid dry_run")
					}
					if dry {
						path += "?dry_run=true"
					}
					delete(keys, "dry_run")
				}
				if len(keys) != 0 {
					return nil, errors.New("unknown arguments")
				}
				return c.call(ctx, cmd.method, path, body)
			}
			cap, err := c.caps(ctx)
			if err != nil {
				return nil, err
			}
			for _, tool := range cap.Tools {
				if tool.Name == n {
					return c.call(ctx, "POST", "/api/plugins/invoke", map[string]any{"id": tool.ID, "tool": tool.Tool, "arguments": args})
				}
			}
			return nil, errors.New("tool unavailable")
		},
		Resources: func(ctx context.Context) ([]mcp.Resource, error) {
			cap, err := c.caps(ctx)
			if err != nil {
				return nil, err
			}
			all := []mcp.Resource{}
			if cap.allows("readonly") {
				all = append(all, mcp.Resource{URI: "salp://node/status", Name: "Node status", MIMEType: "application/json"}, mcp.Resource{URI: "salp://node/plugins", Name: "Installed plugins", MIMEType: "application/json"})
			}
			if cap.allows("admin") {
				all = append(all, mcp.Resource{URI: "salp://node/audit/recent", Name: "Recent audit", MIMEType: "application/json"})
			}
			return all, nil
		},
		Read: func(ctx context.Context, uri string) (any, error) {
			paths := map[string]string{"salp://node/status": "/api/status", "salp://node/plugins": "/api/plugins", "salp://node/audit/recent": "/api/audit"}
			path, ok := paths[uri]
			if !ok {
				return nil, errors.New("resource unavailable")
			}
			return c.call(ctx, "GET", path, nil)
		},
	}
}
func RunMCP(args []string, in io.Reader, out, errOut io.Writer) int {
	f := flag.NewFlagSet("salp mcp", flag.ContinueOnError)
	f.SetOutput(errOut)
	transport := f.String("transport", "stdio", "stdio or http")
	addr := f.String("listen", "127.0.0.1:8849", "numeric loopback MCP listen address")
	token := f.String("token", os.Getenv("SALP_TOKEN"), "node capability token; \"-\" reads it from stdin")
	tokenFile := f.String("token-file", "", "file holding the node capability token (preferred on shared hosts: keeps it off argv)")
	secret := f.String("http-token", os.Getenv("SALP_MCP_HTTP_TOKEN"), "separate MCP HTTP bearer")
	base := f.String("api", os.Getenv("SALP_API"), "node loopback API URL")
	if err := f.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if *base == "" {
		*base = "http://127.0.0.1:8848"
	}
	u, err := localURL(*base)
	if err != nil || f.NArg() > 0 || (*transport != "stdio" && *transport != "http") {
		fmt.Fprintln(errOut, "invalid MCP flags")
		return 2
	}
	tokVal := *token
	// SALP-L24: argv tokens leak through process listings; accept a file or
	// stdin instead (--token-file, or --token -).
	if strings.TrimSpace(*tokenFile) != "" {
		b, err := os.ReadFile(strings.TrimSpace(*tokenFile))
		if err != nil {
			fmt.Fprintln(errOut, "token-file unreadable:", err)
			return 4
		}
		tokVal = strings.TrimSpace(string(b))
	}
	if tokVal == "-" {
		b, err := io.ReadAll(in)
		if err != nil {
			fmt.Fprintln(errOut, "stdin token unreadable:", err)
			return 4
		}
		tokVal = strings.TrimSpace(string(b))
	}
	if tokVal == "" {
		fmt.Fprintln(errOut, "SALP_TOKEN is required (or --token-file / --token -)")
		return 4
	}
	if *transport == "http" && (len(*secret) < 32 || subtle.ConstantTimeCompare([]byte(*secret), []byte(tokVal)) == 1) {
		fmt.Fprintln(errOut, "HTTP requires a distinct MCP bearer of at least 32 characters")
		return 2
	}
	c := mcpClient{base: strings.TrimRight(u.String(), "/"), token: tokVal, http: http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{Proxy: nil}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	srv := c.server()
	if *transport == "stdio" {
		err = srv.ServeStdio(ctx, in, out)
	} else {
		err = srv.ServeHTTP(ctx, *addr, *secret)
	}
	if err != nil && !errors.Is(err, context.Canceled) {
		fmt.Fprintln(errOut, "salp mcp:", err)
		return 1
	}
	return 0
}
