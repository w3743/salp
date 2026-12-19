// Package agentcli implements Salp's noninteractive local-node client.
package agentcli

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// Version can be set using linker flags for released builds.
var Version = "dev"

type fault struct {
	Code      string `json:"code"`
	Message   string `json:"message"`
	Retryable bool   `json:"retryable"`
	Hint      string `json:"hint,omitempty"`
}
type metadata struct {
	Version  string `json:"version"`
	Duration int64  `json:"duration_ms"`
	DryRun   bool   `json:"dry_run"`
}
type envelope struct {
	OK      bool     `json:"ok"`
	Command string   `json:"command"`
	Data    any      `json:"data,omitempty"`
	Error   *fault   `json:"error,omitempty"`
	Meta    metadata `json:"meta"`
}
type options struct {
	api, token string
	timeout    time.Duration
	dry, human bool
	sub        map[string]string
}

func invoke(a []string) (string, any, error) {
	var args map[string]any
	if err := json.Unmarshal([]byte(a[2]), &args); err != nil || args == nil {
		return "", nil, errors.New("expected a JSON object")
	}
	return "", map[string]any{"id": a[0], "tool": a[1], "arguments": args}, nil
}

func optionsFrom(args []string, human bool) ([]string, options, error) {
	o := options{api: os.Getenv("SALP_API"), token: os.Getenv("SALP_TOKEN"), timeout: 15 * time.Second, human: human, sub: map[string]string{}}
	if o.api == "" {
		o.api = "http://127.0.0.1:8848"
	}
	var pos []string
	var format string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			pos = append(pos, args[i+1:]...)
			break
		}
		if !strings.HasPrefix(a, "--") {
			pos = append(pos, a)
			continue
		}
		k, v, eq := strings.Cut(a, "=")
		switch k {
		case "--api", "--token", "--timeout", "--name", "--scope", "--ttl":
			if !eq {
				if i+1 >= len(args) || strings.HasPrefix(args[i+1], "--") {
					return pos, o, fmt.Errorf("%s requires a value", k)
				}
				i++
				v = args[i]
			}
			switch k {
			case "--api":
				o.api = v
			case "--token":
				o.token = v
			case "--timeout":
				d, e := time.ParseDuration(v)
				if e != nil || d <= 0 {
					return pos, o, errors.New("timeout must be a positive duration")
				}
				o.timeout = d
			default:
				key := k[2:]
				if k == "--scope" && o.sub[key] != "" {
					v = o.sub[key] + "," + v
				}
				o.sub[key] = v
			}
		case "--json", "--human", "--dry-run", "--fallback", "--help":
			if eq {
				return pos, o, fmt.Errorf("%s does not take a value", k)
			}
			switch k {
			case "--dry-run":
				o.dry = true
			case "--fallback", "--help":
				o.sub[k[2:]] = "true"
			default:
				if format != "" && format != k {
					return pos, o, errors.New("--json and --human are mutually exclusive")
				}
				format = k
				o.human = k == "--human"
			}
		default:
			return pos, o, errors.New("unknown option; see salp schema")
		}
	}
	return pos, o, nil
}

// Run handles CLI requests and emits exactly one document in machine mode.
func Run(args []string, stdout, stderr io.Writer) int {
	start := time.Now()
	human := isTerminal(stdout)
	pos, opt, err := optionsFrom(args, human)
	cmd := "salp"
	emit := func(code int, data any, problem *fault) int {
		e := envelope{OK: code == 0, Command: cmd, Data: data, Error: problem, Meta: metadata{Version, time.Since(start).Milliseconds(), opt.dry}}
		if opt.human && code != 0 {
			fmt.Fprintf(stderr, "%s: %s\n", problem.Code, problem.Message)
			if problem.Hint != "" {
				fmt.Fprintf(stderr, "提示: %s\n", problem.Hint)
			}
			return code
		}
		var outputErr error
		if opt.human {
			enc := json.NewEncoder(stdout)
			enc.SetIndent("", "  ")
			outputErr = enc.Encode(data)
		} else {
			outputErr = json.NewEncoder(stdout).Encode(e)
		}
		if outputErr != nil {
			fmt.Fprintln(stderr, "cannot write response")
			return 1
		}
		return code
	}
	bad := func(message string) int {
		return emit(2, nil, &fault{"INVALID_ARGUMENT", message, false, "Run salp schema --json to discover commands."})
	}
	if err != nil {
		return bad(err.Error())
	}
	commands := registry()
	if opt.sub["help"] != "" || len(pos) == 1 && pos[0] == "help" {
		if opt.human {
			printHumanHelp(stdout, commands)
			return 0
		}
		return emit(0, map[string]any{"commands": commands}, nil)
	}
	if len(pos) == 0 {
		return bad("missing command")
	}
	name := pos[0]
	tail := pos[1:]
	if len(tail) > 0 && (name == "plugin" || name == "token" || name == "cas" || name == "traffic" && tail[0] == "set-ratio") {
		name += "." + tail[0]
		tail = tail[1:]
	}
	var found *command
	for i := range commands {
		if commands[i].Name == name {
			found = &commands[i]
			break
		}
	}
	if found == nil {
		return bad("unknown command")
	}
	cmd = found.Name
	delete(opt.sub, "help")
	allow := map[string]bool{}
	if cmd == "token.create" {
		allow["name"], allow["scope"], allow["ttl"] = true, true, true
	}
	if cmd == "update" {
		allow["fallback"] = true
	}
	for k := range opt.sub {
		if !allow[k] {
			return bad("option is not supported by this command")
		}
	}
	if len(tail) != len(found.names) {
		return bad("usage: salp " + found.Usage)
	}
	for _, v := range tail {
		if strings.TrimSpace(v) == "" {
			return bad("command arguments cannot be empty")
		}
	}
	if opt.dry && !found.DryRun {
		return bad("command does not support --dry-run")
	}
	switch cmd {
	case "schema":
		return emit(0, map[string]any{"commands": commands}, nil)
	case "version":
		return emit(0, map[string]string{"version": Version}, nil)
	}
	var data any
	var suffix string
	switch {
	case cmd == "token.create":
		data, err = tokenPayload(opt.sub)
	case cmd == "update":
		data = map[string]bool{"force": opt.sub["fallback"] == "true"}
	case found.prepare != nil:
		suffix, data, err = found.prepare(tail)
	}
	if err != nil {
		return bad(err.Error())
	}
	base, err := localURL(opt.api)
	if err != nil {
		return bad(err.Error())
	}
	if opt.token == "" {
		return emit(4, nil, &fault{"PERMISSION_DENIED", "a local API token is required", false, "Supply the least-privilege credential via SALP_TOKEN."})
	}
	base.Path = found.path + suffix
	if opt.dry {
		base.RawQuery = "dry_run=true"
	}
	var body io.Reader
	if data != nil {
		raw, e := json.Marshal(data)
		if e != nil {
			return bad("arguments could not be encoded")
		}
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(found.method, base.String(), body)
	if err != nil {
		return bad("invalid local API request")
	}
	if opt.token != "" {
		if strings.ContainsAny(opt.token, "\r\n\t ") {
			return bad("invalid bearer token format")
		}
		req.Header.Set("Authorization", "Bearer "+opt.token)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	// Never consult environment proxies or follow a redirect with credentials.
	transport := &http.Transport{Proxy: nil}
	defer transport.CloseIdleConnections()
	client := http.Client{Timeout: opt.timeout, Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		var n net.Error
		if errors.As(err, &n) && n.Timeout() {
			return emit(7, nil, &fault{"TIMEOUT", "local API request timed out", true, "Retry with backoff."})
		}
		return emit(3, nil, &fault{"NODE_UNREACHABLE", "could not reach local Salp node", true, "Start salp serve or salp desktop."})
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		code, f := httpFault(resp.StatusCode, found.Scope)
		return emit(code, nil, f)
	}
	if resp.StatusCode == http.StatusNoContent {
		return emit(0, map[string]any{}, nil)
	}
	const max = 16 << 20
	raw, e := io.ReadAll(io.LimitReader(resp.Body, max+1))
	if e != nil || len(raw) > max || !json.Valid(raw) {
		return emit(1, nil, &fault{"INVALID_RESPONSE", "local node returned an invalid JSON response", false, "Check your Salp node version."})
	}
	return emit(0, json.RawMessage(raw), nil)
}
func localURL(raw string) (*url.URL, error) {
	u, e := url.Parse(raw)
	bad := errors.New("API must be an http URL with a literal loopback IP and optional port")
	if e != nil || u.Scheme != "http" || u.User != nil || u.Host == "" || u.Path != "" && u.Path != "/" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return nil, bad
	}
	a, e := netip.ParseAddr(u.Hostname())
	if e != nil || !a.IsLoopback() || a.Zone() != "" {
		return nil, bad
	}
	if p := u.Port(); p != "" {
		n, e := strconv.Atoi(p)
		if e != nil || n < 1 || n > 65535 {
			return nil, bad
		}
	}
	return u, nil
}
func httpFault(status int, scope string) (int, *fault) {
	switch status {
	case 400, 405, 422:
		return 2, &fault{"INVALID_ARGUMENT", "local node rejected the arguments", false, "Run salp schema --json."}
	case 401, 403:
		return 4, &fault{"PERMISSION_DENIED", "local node refused authorization", false, "Ask the user to authorize the " + scope + " scope."}
	case 404, 410:
		return 5, &fault{"NOT_FOUND", "local node could not find the resource", false, "Check the target or node version."}
	case 423, 428:
		return 6, &fault{"CONFIRMATION_REQUIRED", "operation requires user confirmation", false, "Show the user the dry-run result."}
	case 408, 429, 502, 503, 504:
		return 7, &fault{"TEMPORARILY_UNAVAILABLE", "local node or peer is temporarily unavailable", true, "Retry with backoff."}
	default:
		return 1, &fault{"NODE_ERROR", "unexpected response from the local node", false, "Check the node logs."}
	}
}

func printHumanHelp(w io.Writer, commands []command) {
	fmt.Fprintln(w, "樽海鞘 Salp — 无中心网络基础设施与插件平台")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "常用启动方式：")
	fmt.Fprintln(w, "  salp tui [--lang zh|en]     打开 pi 风格多语言终端界面（聊天/组网/插件）")
	fmt.Fprintln(w, "  salp                        启动桌面模式并打开本地控制台")
	fmt.Fprintln(w, "  salp desktop [--no-browser] 启动桌面节点与系统托盘")
	fmt.Fprintln(w, "  salp serve [flags]          以服务端/后台模式运行节点")
	fmt.Fprintln(w, "  salp mcp                    启动 MCP 标准输入输出接口")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "本地节点管理命令（支持 --json 输出结构化结果）：")
	for _, c := range commands {
		scope := ""
		if c.Scope != "" {
			scope = " [" + c.Scope + "]"
		}
		fmt.Fprintf(w, "  salp %-36s%s\n", c.Usage, scope)
	}
	fmt.Fprintln(w)
	fmt.Fprintln(w, "常用选项：--api <url>  --token <token>  --dry-run  --json  --human")
	fmt.Fprintln(w, "示例：salp status --human  或  salp schema --json")
}
