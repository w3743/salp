// Command salpctl is the Salp CLI for daemon management, IPv6 traffic offloading,
// out-of-band fallback recovery, and community/official plugin tooling.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

const defaultAPI = "http://127.0.0.1:8848"

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	base := os.Getenv("SALP_API")
	if base == "" {
		base = defaultAPI
	}
	args := os.Args[1:]
	var err error
	switch args[0] {
	case "status":
		err = doJSON(http.MethodGet, base+"/api/status", nil, true)
	case "netgrade":
		err = doJSON(http.MethodGet, base+"/api/netgrade", nil, true)
	case "traffic":
		if len(args) >= 3 && args[1] == "set-ratio" {
			rat, pErr := strconv.ParseFloat(args[2], 64)
			if pErr != nil {
				err = fmt.Errorf("invalid ratio %q: %w", args[2], pErr)
			} else {
				err = doJSON(http.MethodPost, base+"/api/traffic", map[string]any{"max_relay_ratio": rat}, true)
			}
		} else {
			err = doJSON(http.MethodGet, base+"/api/traffic", nil, true)
		}
	case "update":
		force := len(args) >= 2 && args[1] == "--fallback"
		err = doJSON(http.MethodPost, base+"/api/fallback/recover", map[string]any{"force": force}, true)
	case "fallback":
		err = fallbackDevCommand(args[1:])
	case "join":
		if len(args) < 2 {
			err = errors.New("usage: salpctl join <INV3:...|INV4:...>")
		} else {
			err = doJSON(http.MethodPost, base+"/api/join", map[string]any{"invite": args[1]}, true)
		}
	case "leave":
		fmt.Println("leave: clearing local session view (daemon identity retained)")
	case "plugin":
		err = pluginCommand(base, args[1:])
	case "version":
		fmt.Println("salpctl 2.1")
	default:
		err = fmt.Errorf("unknown command %q", args[0])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "salpctl:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `salpctl commands:
  status
  netgrade
  traffic [set-ratio <0.05..0.80>]
  update [--fallback]
  fallback pack-mirror --artifact=<bin> --version=<ver> --seq=<N> --out-dir=<dir> [--peer=<uri>...] [--webseed=<url>...]
  fallback sign-mirror <official-fallback.json> --key=<hex|base64url seed>...
  fallback verify-mirror <official-fallback.json> --root=<base64url pubkey>... [--min-seq=<N>]
  join <INV>
  leave
  plugin list
  plugin install <path>
  plugin grant <id> [type:scope ...]
  plugin enable|disable|start|stop|remove <id>
  plugin init --lang=go|rust [dir]
  plugin pack [dir]
  plugin publish [dir]
  plugin revoke <plugin_id> <version>
  plugin official-sign <manifest.json> --key=<hex|base64 seed> [--out=...]
  plugin official-verify <manifest.json> --root=<base64url public key>...
  plugin official-stage <dir>
  plugin official-activate <plugin_id>
  plugin official-rollback <plugin_id>`)
}

func pluginCommand(base string, args []string) error {
	if len(args) == 0 {
		return errors.New("missing plugin subcommand")
	}
	switch args[0] {
	case "list":
		return doJSON(http.MethodGet, base+"/api/plugins", nil, true)
	case "install":
		if len(args) < 2 {
			return errors.New("usage: salpctl plugin install <path>")
		}
		return doJSON(http.MethodPost, base+"/api/plugins/install", map[string]any{"path": args[1]}, true)
	case "grant":
		if len(args) < 2 {
			return errors.New("usage: salpctl plugin grant <id> [type:scope ...]")
		}
		var caps []map[string]string
		for _, spec := range args[2:] {
			capType, scope, ok := strings.Cut(spec, ":")
			if !ok {
				return fmt.Errorf("capability must be type:scope, got %q", spec)
			}
			caps = append(caps, map[string]string{"type": capType, "scope": scope})
		}
		return doJSON(http.MethodPost, base+"/api/plugins/grant", map[string]any{"id": args[1], "capabilities": caps}, true)
	case "enable", "disable", "start", "stop", "remove":
		if len(args) < 2 {
			return fmt.Errorf("usage: salpctl plugin %s <id>", args[0])
		}
		return doJSON(http.MethodPost, base+"/api/plugins/action", map[string]any{"id": args[1], "action": args[0]}, true)
	case "init", "pack", "publish", "revoke", "official-sign", "official-verify",
		"official-stage", "official-activate", "official-rollback":
		return pluginDevCommand(args)
	default:
		return fmt.Errorf("unknown plugin subcommand %q", args[0])
	}
}

func doJSON(method, url string, payload any, printBody bool) error {
	var body io.Reader
	if payload != nil {
		raw, err := json.Marshal(payload)
		if err != nil {
			return err
		}
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, url, body)
	if err != nil {
		return err
	}
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := (&http.Client{Timeout: 30 * time.Second}).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	if printBody {
		var out bytes.Buffer
		if err := json.Indent(&out, raw, "", "  "); err == nil {
			fmt.Println(out.String())
		} else {
			fmt.Println(string(raw))
		}
	}
	return nil
}
