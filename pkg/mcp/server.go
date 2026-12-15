// Package mcp implements a small JSON-RPC Model Context Protocol server.
// The provider decides what the authenticated principal can see and execute.
package mcp

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"strings"
	"time"
)

const maxMessage = 1 << 20
const protocolVersion = "2025-11-25"

type Tool struct {
	Name        string          `json:"name"`
	Description string          `json:"description,omitempty"`
	InputSchema json.RawMessage `json:"inputSchema"`
}

type Resource struct {
	URI         string `json:"uri"`
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	MIMEType    string `json:"mimeType,omitempty"`
}

type Server struct {
	Version   string
	Tools     func(context.Context) ([]Tool, error)
	Call      func(context.Context, string, json.RawMessage) (any, error)
	Resources func(context.Context) ([]Resource, error)
	Read      func(context.Context, string) (any, error)
}

type request struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
}
type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}
type response struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

func supported(version string) bool {
	switch version {
	case "2024-11-05", "2025-03-26", "2025-06-18", protocolVersion:
		return true
	}
	return false
}

func (s Server) dispatch(ctx context.Context, raw []byte) *response {
	var r request
	a := &response{JSONRPC: "2.0"}
	fail := func(code int, msg string) *response { a.Error = &rpcError{code, msg}; return a }
	if !json.Valid(raw) {
		return fail(-32700, "Parse error")
	}
	if json.Unmarshal(raw, &r) != nil || r.JSONRPC != "2.0" || r.Method == "" {
		return fail(-32600, "Invalid Request")
	}
	if len(r.ID) == 0 {
		return nil
	}
	if b := r.ID[0]; b != '"' && b != '-' && (b < '0' || b > '9') {
		return fail(-32600, "Invalid request ID")
	}
	a.ID = r.ID
	switch r.Method {
	case "initialize":
		var arg struct {
			Protocol string `json:"protocolVersion"`
		}
		if json.Unmarshal(r.Params, &arg) != nil || arg.Protocol == "" {
			return fail(-32602, "Missing protocolVersion")
		}
		v := arg.Protocol
		if !supported(v) {
			v = protocolVersion
		}
		caps := map[string]any{}
		if s.Tools != nil && s.Call != nil {
			caps["tools"] = struct{}{}
		}
		if s.Resources != nil && s.Read != nil {
			caps["resources"] = struct{}{}
		}
		ver := s.Version
		if ver == "" {
			ver = "dev"
		}
		a.Result = map[string]any{"protocolVersion": v, "capabilities": caps, "serverInfo": map[string]string{"name": "salp", "version": ver}}
	case "ping":
		a.Result = struct{}{}
	case "tools/list":
		if s.Tools == nil || s.Call == nil {
			return fail(-32601, "Method not found")
		}
		tools, err := s.Tools(ctx)
		if err != nil {
			return fail(-32603, "Tool discovery failed")
		}
		if tools == nil {
			tools = []Tool{}
		}
		a.Result = map[string]any{"tools": tools}
	case "tools/call":
		if s.Tools == nil || s.Call == nil {
			return fail(-32601, "Method not found")
		}
		var arg struct {
			Name      string
			Arguments json.RawMessage
		}
		if json.Unmarshal(r.Params, &arg) != nil || arg.Name == "" {
			return fail(-32602, "Missing tool name")
		}
		if len(arg.Arguments) == 0 {
			arg.Arguments = json.RawMessage(`{}`)
		}
		if arg.Arguments[0] != '{' {
			return fail(-32602, "Tool arguments must be an object")
		}
		tools, err := s.Tools(ctx)
		if err != nil {
			return fail(-32603, "Tool discovery failed")
		}
		allowed := false
		for _, tool := range tools {
			if tool.Name == arg.Name {
				allowed = true
				break
			}
		}
		if !allowed {
			return fail(-32602, "Tool unavailable for this session")
		}
		result, err := s.Call(ctx, arg.Name, arg.Arguments)
		content := func(text string) []map[string]string { return []map[string]string{{"type": "text", "text": text}} }
		if err != nil {
			a.Result = map[string]any{"isError": true, "content": content(err.Error())}
			break
		}
		data, err := json.Marshal(result)
		if err != nil {
			return fail(-32603, "Tool result cannot be encoded")
		}
		a.Result = map[string]any{"content": content(string(data))}
	case "resources/list":
		if s.Resources == nil || s.Read == nil {
			return fail(-32601, "Method not found")
		}
		list, err := s.Resources(ctx)
		if err != nil {
			return fail(-32603, "Resource discovery failed")
		}
		if list == nil {
			list = []Resource{}
		}
		a.Result = map[string]any{"resources": list}
	case "resources/templates/list":
		if s.Resources == nil || s.Read == nil {
			return fail(-32601, "Method not found")
		}
		a.Result = map[string]any{"resourceTemplates": []any{}}
	case "resources/read":
		if s.Resources == nil || s.Read == nil {
			return fail(-32601, "Method not found")
		}
		var arg struct{ URI string }
		if json.Unmarshal(r.Params, &arg) != nil || arg.URI == "" {
			return fail(-32602, "Missing resource URI")
		}
		list, err := s.Resources(ctx)
		if err != nil {
			return fail(-32603, "Resource discovery failed")
		}
		found := false
		for _, res := range list {
			if res.URI == arg.URI {
				found = true
				break
			}
		}
		if !found {
			return fail(-32002, "Resource unavailable for this session")
		}
		result, err := s.Read(ctx, arg.URI)
		if err != nil {
			return fail(-32603, "Resource read failed")
		}
		data, err := json.Marshal(result)
		if err != nil {
			return fail(-32603, "Resource result cannot be encoded")
		}
		a.Result = map[string]any{"contents": []map[string]string{{"uri": arg.URI, "mimeType": "application/json", "text": string(data)}}}
	default:
		return fail(-32601, "Method not found")
	}
	return a
}

// ServeStdio reads newline-delimited JSON-RPC messages without writing logs
// or progress text to the protocol stream.
func (s Server) ServeStdio(ctx context.Context, in io.Reader, out io.Writer) error {
	scanner := bufio.NewScanner(in)
	scanner.Buffer(make([]byte, 4096), maxMessage)
	enc := json.NewEncoder(out)
	for scanner.Scan() {
		if err := ctx.Err(); err != nil {
			return err
		}
		if a := s.dispatch(ctx, scanner.Bytes()); a != nil {
			if err := enc.Encode(a); err != nil {
				return err
			}
		}
	}
	return scanner.Err()
}

func loopbackHost(host string) bool {
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// HTTPHandler serves the stateless Streamable HTTP endpoint. The distinct
// nonempty bearer credential authenticates the caller; it is never forwarded
// to the backend or returned to the caller.
func (s Server) HTTPHandler(token string) (http.Handler, error) {
	if strings.TrimSpace(token) == "" {
		return nil, errors.New("MCP HTTP requires a bearer credential")
	}
	want := sha256.Sum256([]byte("Bearer " + token))
	mux := http.NewServeMux()
	mux.HandleFunc("/mcp", func(w http.ResponseWriter, r *http.Request) {
		host, _, err := net.SplitHostPort(r.Host)
		if err != nil {
			host = strings.Trim(r.Host, "[]")
		}
		if r.Header.Get("Origin") != "" || (!loopbackHost(host) && host != "localhost") {
			http.Error(w, "MCP HTTP allows native loopback clients only", http.StatusForbidden)
			return
		}
		got := sha256.Sum256([]byte(r.Header.Get("Authorization")))
		if subtle.ConstantTimeCompare(want[:], got[:]) != 1 {
			w.Header().Set("WWW-Authenticate", "Bearer")
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if v := r.Header.Get("MCP-Protocol-Version"); v != "" && !supported(v) {
			http.Error(w, "Unsupported protocol version", http.StatusBadRequest)
			return
		}
		typ, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if typ != "application/json" {
			http.Error(w, "Expected application/json", http.StatusUnsupportedMediaType)
			return
		}
		data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxMessage))
		if err != nil {
			var large *http.MaxBytesError
			if errors.As(err, &large) {
				http.Error(w, "Message too large", http.StatusRequestEntityTooLarge)
			} else {
				http.Error(w, "Cannot read request", http.StatusBadRequest)
			}
			return
		}
		a := s.dispatch(r.Context(), data)
		if a == nil {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(w).Encode(a)
	})
	return mux, nil
}

// ServeHTTP binds only to an explicit numeric loopback IP.
func (s Server) ServeHTTP(ctx context.Context, addr, token string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil || !loopbackHost(host) {
		return fmt.Errorf("MCP HTTP requires a numeric loopback address")
	}
	h, err := s.HTTPHandler(token)
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	srv := http.Server{Handler: h, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, IdleTimeout: 30 * time.Second, WriteTimeout: 60 * time.Second, BaseContext: func(net.Listener) context.Context { return ctx }}
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			stop, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			if srv.Shutdown(stop) != nil {
				_ = srv.Close()
			}
		case <-done:
		}
	}()
	if err := srv.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
