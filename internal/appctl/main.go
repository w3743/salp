// Package appctl implements owner-operated release and plugin tooling.
package appctl

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"time"
)

const defaultAPI = "http://127.0.0.1:8848"

// Run serves local developer/owner workflows, not agent-discoverable tools.
func Run(args []string) int {
	if len(args) < 1 {
		return 2
	}
	var err error
	switch args[0] {
	case "fallback":
		err = fallbackDevCommand(args[1:])
	case "plugin":
		if len(args) > 1 && args[1] == "grant" {
			if len(args) < 3 {
				err = errors.New("usage: salp plugin grant <id> [type:scope ...]")
				break
			}
			base := os.Getenv("SALP_API")
			if base == "" {
				base = defaultAPI
			}
			var caps []map[string]string
			for _, spec := range args[3:] {
				kind, scope, ok := strings.Cut(spec, ":")
				if !ok {
					err = errors.New("capability must be type:scope")
					break
				}
				caps = append(caps, map[string]string{"type": kind, "scope": scope})
			}
			if err == nil {
				err = doJSON(http.MethodPost, base+"/api/plugins/grant", map[string]any{"id": args[2], "capabilities": caps}, true)
			}
		} else {
			err = pluginDevCommand(args[1:])
		}
	default:
		return 2
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "salp:", err)
		return 1
	}
	return 0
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
	client := &http.Client{Timeout: 30 * time.Second}
	if token := os.Getenv("SALP_TOKEN"); token != "" {
		ip, e := netip.ParseAddr(req.URL.Hostname())
		if e != nil || !ip.IsLoopback() || req.URL.Scheme != "http" || req.URL.User != nil {
			return errors.New("SALP_TOKEN may only be sent to a literal HTTP loopback address")
		}
		req.Header.Set("Authorization", "Bearer "+token)
		client.Transport = &http.Transport{}
		client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	}
	resp, err := client.Do(req)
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
