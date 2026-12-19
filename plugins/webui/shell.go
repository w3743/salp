package webui

import (
	"context"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"

	"github.com/w3743/salp/pkg/pluginhost/pb"
)

// MountedPlugin binds an installed plugin record to its UI HTTP handler.
type MountedPlugin struct {
	PluginID    string
	Name        string
	Version     string
	TrustTier   pb.TrustTier
	PublisherFP string
	Handler     http.Handler
}

// Shell is the host-controlled WebUI shell and /p/<plugin_id>/* reverse proxy.
// Only Shell renders the top provenance banner ("推荐" vs "社区"); plugin
// handlers cannot spoof trust tiers or escape CSP/Origin isolation.
type Shell struct {
	mu      sync.RWMutex
	peerID  string
	plugins map[string]MountedPlugin
}

// NewShell creates a host-controlled WebUI shell.
func NewShell(peerID string) *Shell {
	return &Shell{
		peerID:  peerID,
		plugins: make(map[string]MountedPlugin),
	}
}

func (s *Shell) Manifest() *pb.PluginManifest { return Manifest() }

// SetPeerID updates the displayed local node PeerID.
func (s *Shell) SetPeerID(peerID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.peerID = peerID
}

// Mount registers or replaces a plugin's HTTP handler under /p/<plugin_id>/.
func (s *Shell) Mount(m MountedPlugin) error {
	id := strings.ToLower(strings.TrimSpace(m.PluginID))
	if id == "" || strings.ContainsAny(id, "/.\\ ") || m.Handler == nil {
		return fmt.Errorf("webui: invalid plugin mount %q", m.PluginID)
	}
	m.PluginID = id
	if m.Name == "" {
		m.Name = id
	}
	s.mu.Lock()
	s.plugins[id] = m
	s.mu.Unlock()
	return nil
}

// Unmount removes a plugin's UI route (for example on stop or revocation).
func (s *Shell) Unmount(pluginID string) {
	s.mu.Lock()
	delete(s.plugins, strings.ToLower(strings.TrimSpace(pluginID)))
	s.mu.Unlock()
}

// ListMounted returns a sorted snapshot of mounted plugin UI routes.
func (s *Shell) ListMounted() []MountedPlugin {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]MountedPlugin, 0, len(s.plugins))
	for _, m := range s.plugins {
		out = append(out, m)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].PluginID < out[j].PluginID })
	return out
}

// Serve handles /salp/official/webui/1.0 control/manifest queries over net.Conn.
func (s *Shell) Serve(ctx context.Context, conn net.Conn) error {
	defer conn.Close()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	mounted := s.ListMounted()
	ids := make([]string, 0, len(mounted))
	for _, m := range mounted {
		ids = append(ids, m.PluginID)
	}
	raw, _ := json.Marshal(map[string]any{
		"ok":             true,
		"mounted_routes": ids,
	})
	_, err := conn.Write(raw)
	return err
}

// ServeHTTP serves /p/<plugin_id>/* requests with host-enforced security
// headers and unforgeable trust-tier banner injection on HTML responses.
func (s *Shell) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")

	if r.URL.Path == "/p" || r.URL.Path == "/p/" {
		s.renderDirectory(w)
		return
	}
	rest := strings.TrimPrefix(r.URL.Path, "/p/")
	slash := strings.IndexByte(rest, '/')
	pluginID := rest
	if slash >= 0 {
		pluginID = rest[:slash]
	}
	pluginID = strings.ToLower(strings.TrimSpace(pluginID))
	s.mu.RLock()
	mp, ok := s.plugins[pluginID]
	peerID := s.peerID
	s.mu.RUnlock()
	if !ok {
		http.NotFound(w, r)
		return
	}
	if mp.TrustTier == pb.TrustTier_TRUST_TIER_REVOKED {
		http.Error(w, "plugin revoked", http.StatusForbidden)
		return
	}

	// Only mounted, non-revoked plugin handlers may render inside the local
	// console. The console keeps its source label outside this document.
	w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'none'; frame-ancestors 'self'; base-uri 'none'; form-action 'self'")
	w.Header().Set("X-Frame-Options", "SAMEORIGIN")

	rec := httptest.NewRecorder()
	mp.Handler.ServeHTTP(rec, r)
	res := rec.Result()
	defer res.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(res.Body, 8<<20))

	for k, vals := range res.Header {
		switch strings.ToLower(k) {
		case "content-security-policy", "content-length", "x-frame-options", "set-cookie", "refresh":
			continue
		}
		if mp.TrustTier != pb.TrustTier_TRUST_TIER_OFFICIAL && strings.EqualFold(k, "Location") {
			continue
		}
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	w.Header().Set("X-Salp-Trust-Tier", TierLabel(mp.TrustTier))
	ct := res.Header.Get("Content-Type")
	if strings.Contains(strings.ToLower(ct), "text/html") {
		banner := fmt.Sprintf(
			`<div data-salp-host-banner="1" style="background:#12263f;color:#fff;padding:10px 16px;font-family:system-ui,sans-serif;display:flex;justify-content:space-between;align-items:center"><span><strong>樽海鞘 Salp</strong> · 插件: %s (%s) · 节点: %s</span><span><span style="padding:2px 8px;border-radius:999px;background:%s;color:#fff">%s</span> %s <a href="/" style="color:#93c5fd;margin-left:12px">返回控制台</a></span></div>`,
			html.EscapeString(mp.Name),
			html.EscapeString(mp.PluginID),
			html.EscapeString(peerID),
			bannerColor(mp.TrustTier),
			html.EscapeString(TierLabel(mp.TrustTier)),
			html.EscapeString(mp.PublisherFP),
		)
		htmlStr := string(body)
		if idx := strings.Index(strings.ToLower(htmlStr), "<body>"); idx >= 0 {
			pos := idx + len("<body>")
			htmlStr = htmlStr[:pos] + banner + htmlStr[pos:]
		} else {
			htmlStr = banner + htmlStr
		}
		w.WriteHeader(res.StatusCode)
		_, _ = io.WriteString(w, htmlStr)
		return
	}
	w.WriteHeader(res.StatusCode)
	_, _ = w.Write(body)
}

func bannerColor(t pb.TrustTier) string {
	if t == pb.TrustTier_TRUST_TIER_OFFICIAL {
		return "#1f7a4d"
	}
	return "#8a4b08"
}

func (s *Shell) renderDirectory(w http.ResponseWriter) {
	mounted := s.ListMounted()
	var rows strings.Builder
	if len(mounted) == 0 {
		rows.WriteString(`<div class="empty">当前暂无已挂载的插件工作区。</div>`)
	} else {
		for _, m := range mounted {
			badge := "b-warn"
			if m.TrustTier == pb.TrustTier_TRUST_TIER_OFFICIAL {
				badge = "b-ok"
			} else if m.TrustTier == pb.TrustTier_TRUST_TIER_REVOKED {
				badge = "b-err"
			}
			rows.WriteString(fmt.Sprintf(`<div class="item"><div><strong>%s</strong> <span class="badge %s">%s</span> <span class="muted small mono">%s</span></div><a class="btn btn-sm btn-primary" href="/p/%s/">打开</a></div>`,
				html.EscapeString(m.Name),
				badge,
				html.EscapeString(TierLabel(m.TrustTier)),
				html.EscapeString(m.PluginID),
				html.EscapeString(m.PluginID),
			))
		}
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = fmt.Fprintf(w, `<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Salp · 插件工作区</title><link rel="stylesheet" href="/assets/app.css"></head><body><main class="setup-wrap"><div class="panel-head"><h1>已挂载插件工作区</h1><a class="btn btn-sm" href="/">返回控制台</a></div><section class="panel"><div class="list">%s</div></section></main></body></html>`, rows.String())
}
