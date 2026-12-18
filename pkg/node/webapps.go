package node

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"html/template"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"

	"github.com/w3743/salp/pkg/appmgr"
	"github.com/w3743/salp/pkg/identity"
	"github.com/w3743/salp/plugins/webui"
)

// A catalog is an independent authority, not a grant to sign admission,
// legacy plugins or node updates. Do not fall back to the other root sets.
func configureAppRegistryTrust(cfg Config, networkTrust *identity.TrustStore) (*identity.TrustStore, error) {
	if cfg.AppRegistryURL == "" {
		return nil, nil
	}
	roots := identity.NewTrustStore()
	updateRoots := identity.NewTrustStore()
	for _, encoded := range cfg.UpdateRootPublicKeys {
		raw, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(encoded))
		if err == nil && len(raw) == ed25519.PublicKeySize {
			_ = updateRoots.AddRoot(raw)
		}
	}
	for _, encoded := range cfg.AppRegistryRootPublicKeys {
		raw, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(encoded))
		if err != nil || len(raw) != ed25519.PublicKeySize {
			return nil, errors.New("invalid app registry root public key")
		}
		key := ed25519.PublicKey(raw)
		if networkTrust.IsTrustedRoot(key) || updateRoots.IsTrustedRoot(key) {
			return nil, errors.New("app registry roots must be separate from network and software update roots")
		}
		_ = roots.AddRoot(key)
	}
	if len(roots.Roots()) < 3 || len(roots.Roots()) > 32 {
		return nil, errors.New("the app registry requires between 3 and 32 distinct app registry roots")
	}
	return roots, nil
}

var webAppList = template.Must(template.New("apps").Parse(`<!doctype html>
<html lang="zh-CN"><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1"><title>Salp 应用中心</title>
<link rel=stylesheet href="/_salp/theme.css">
<style>body{max-width:42rem;margin:3rem auto;padding:0 1rem;font:16px var(--sans);background:var(--bg);color:var(--tx)}a{color:var(--pri)}label{display:block;margin:.7rem 0}input[type=text]{width:min(42rem,100%)}li{margin:.8rem 0}li form{display:inline;margin-left:1rem}</style>
<p><a href="/">‹ Salp 控制台</a></p><h1>应用中心</h1>
{{if .RegistryConfigured}}<h2>官方目录</h2>
{{if .RegistryUnavailable}}<p>暂时无法获取可信应用目录。</p>{{end}}
<ul>{{range .Catalog}}<li>{{.Name}} <small>{{.Version}}</small>
<form method=post action="/apps/download"><input type=hidden name=csrf value="{{$.CSRF}}"><button name=id value="{{.ID}}">下载并启用</button></form></li>{{end}}</ul>
{{end}}
<p>下载应用包后，从独立可信的渠道核对发布者公钥。验签通过才会安装。</p>
<form method=post action="/apps/install" enctype="multipart/form-data">
<input type=hidden name=csrf value="{{.CSRF}}">
<label>应用包 <input type=file name=package accept=".json,application/json" required></label>
<label>发布者 Ed25519 公钥（64 个十六进制字符） <input type=text name=publisher minlength=64 maxlength=64 required autocomplete=off></label>
<button>验签并安装</button></form>
<h2>已安装</h2><ul>{{range .Apps}}<li>{{if .Enabled}}<a href="/apps/open/{{.ID}}" target="_blank" rel="noopener">{{.Name}}</a>{{else}}{{.Name}}（已停用）{{end}} <small>{{.Version}}</small>
<form method=post action="/apps/state"><input type=hidden name=csrf value="{{$.CSRF}}"><input type=hidden name=id value="{{.ID}}"><button name=action value="{{if .Enabled}}disable{{else}}enable{{end}}">{{if .Enabled}}停用{{else}}启用{{end}}</button></form>
<form method=post action="/apps/remove"><input type=hidden name=csrf value="{{$.CSRF}}"><input type=hidden name=id value="{{.ID}}"><button>卸载</button></form></li>{{else}}<li>还未安装应用</li>{{end}}</ul></html>`))

// serveInstalledWebApp is a read-only, non-admin origin. V1 packages remain
// passive until a manifest with explicit runtime permissions is supported.
func (d *Node) serveInstalledWebApp(w http.ResponseWriter, r *http.Request, id string) {
	if d.cfg.Mode != "desktop" || d.webApps == nil ||
		(r.Method != http.MethodGet && r.Method != http.MethodHead) {
		http.NotFound(w, r)
		return
	}
	if r.URL.Path != "/" && r.URL.Path != "/index.html" && r.URL.Path != "/_salp/theme.css" {
		http.NotFound(w, r)
		return
	}
	enabled, err := d.webApps.IsEnabled(id)
	if err != nil || !enabled {
		http.NotFound(w, r)
		return
	}
	p, err := d.webApps.Open(id)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if r.URL.Path == "/_salp/theme.css" {
		webui.ServeTheme(w, r)
		return
	}
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'none'; style-src 'self' 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if r.Method == http.MethodGet {
		_, _ = w.Write(p.HTML)
	}
}

func (d *Node) handleWebApps(w http.ResponseWriter, r *http.Request) {
	ip, _, _ := net.SplitHostPort(r.RemoteAddr)
	origin := r.Header.Get("Origin")
	if d.cfg.Mode != "desktop" || !localHost(r.Host) || !net.ParseIP(ip).IsLoopback() {
		http.NotFound(w, r)
		return
	}
	if r.Header.Get("Sec-Fetch-Site") == "cross-site" || (origin != "" && origin != "http://"+r.Host) {
		http.Error(w, "Web apps require the local console", http.StatusForbidden)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'self' 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
	switch {
	case r.URL.Path == "/apps/" && (r.Method == http.MethodGet || r.Method == http.MethodHead):
		apps, err := d.webApps.List()
		if err != nil {
			http.Error(w, "cannot list installed apps", 500)
			return
		}
		type appRow struct {
			appmgr.Manifest
			Enabled bool
		}
		rows := make([]appRow, 0, len(apps))
		for _, app := range apps {
			enabled, err := d.webApps.IsEnabled(app.ID)
			if err != nil {
				http.Error(w, "cannot read app state", 500)
				return
			}
			rows = append(rows, appRow{app, enabled})
		}
		var catalog []appmgr.RegistryEntry
		var registryErr error
		if d.cfg.AppRegistryURL != "" {
			catalog, registryErr = appmgr.FetchRegistry(r.Context(), d.cfg.AppRegistryURL, d.appRegistryTrust)
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_ = webAppList.Execute(w, struct {
			CSRF                                    string
			Apps                                    []appRow
			Catalog                                 []appmgr.RegistryEntry
			RegistryConfigured, RegistryUnavailable bool
		}{d.csrf, rows, catalog, d.cfg.AppRegistryURL != "", registryErr != nil})
	case strings.HasPrefix(r.URL.Path, "/apps/open/") && (r.Method == http.MethodGet || r.Method == http.MethodHead):
		id := strings.TrimPrefix(r.URL.Path, "/apps/open/")
		enabled, err := d.webApps.IsEnabled(id)
		if err != nil || !enabled || (d.gateway != nil && d.gateway.HasRegisteredSite(id)) {
			http.NotFound(w, r)
			return
		}
		if _, err := d.webApps.Open(id); err != nil {
			http.NotFound(w, r)
			return
		}
		host := id + ".salp.localhost"
		if _, port, err := net.SplitHostPort(r.Host); err == nil {
			host = net.JoinHostPort(host, port)
		}
		http.Redirect(w, r, (&url.URL{Scheme: "http", Host: host, Path: "/"}).String(), http.StatusSeeOther)
	case r.URL.Path == "/apps/install" && r.Method == http.MethodPost:
		r.Body = http.MaxBytesReader(w, r.Body, appmgr.MaxPackage+8192)
		if err := r.ParseMultipartForm(appmgr.MaxPackage + 8192); err != nil {
			http.Error(w, "invalid or oversized Web app upload", 400)
			return
		}
		defer r.MultipartForm.RemoveAll()
		if origin == "" || !sameSecret(r.PostForm.Get("csrf"), d.csrf) {
			http.Error(w, "invalid console request", 403)
			return
		}
		f, _, err := r.FormFile("package")
		if err != nil {
			http.Error(w, "select an app package", 400)
			return
		}
		defer f.Close()
		b, err := io.ReadAll(io.LimitReader(f, appmgr.MaxPackage+1))
		if err != nil {
			http.Error(w, "cannot read app package", 400)
			return
		}
		if _, err := d.webApps.Install(b, strings.TrimSpace(r.PostForm.Get("publisher"))); err != nil {
			if errors.Is(err, appmgr.ErrExists) {
				http.Error(w, err.Error(), 409)
				return
			}
			if errors.As(err, new(*os.PathError)) {
				http.Error(w, "cannot store Web app", 500)
				return
			}
			http.Error(w, err.Error(), 400)
			return
		}
		http.Redirect(w, r, "/apps/", http.StatusSeeOther)
	case (r.URL.Path == "/apps/remove" || r.URL.Path == "/apps/state" || r.URL.Path == "/apps/download") && r.Method == http.MethodPost:
		r.Body = http.MaxBytesReader(w, r.Body, 4096)
		if err := r.ParseForm(); err != nil {
			http.Error(w, "invalid request", 400)
			return
		}
		if origin == "" || !sameSecret(r.PostForm.Get("csrf"), d.csrf) {
			http.Error(w, "invalid console request", 403)
			return
		}
		var err error
		if r.URL.Path == "/apps/state" {
			action := r.PostForm.Get("action")
			if action != "enable" && action != "disable" {
				http.Error(w, "invalid app action", 400)
				return
			}
			err = d.webApps.SetEnabled(r.PostForm.Get("id"), action == "enable")
		} else if r.URL.Path == "/apps/download" {
			id := r.PostForm.Get("id")
			if d.cfg.AppRegistryURL == "" || !appmgr.ValidID(id) || (d.gateway != nil && d.gateway.HasRegisteredSite(id)) {
				http.Error(w, "app is unavailable", 400)
				return
			}
			if _, err := d.webApps.InstallFromRegistry(r.Context(), d.cfg.AppRegistryURL, id, d.appRegistryTrust); err != nil {
				if errors.Is(err, appmgr.ErrExists) {
					http.Error(w, "app is already installed", 409)
					return
				}
				http.Error(w, "cannot verify or download signed app", 502)
				return
			}
		} else {
			err = d.webApps.Remove(r.PostForm.Get("id"))
		}
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				http.NotFound(w, r)
				return
			}
			http.Error(w, "cannot change Web app", 500)
			return
		}
		http.Redirect(w, r, "/apps/", http.StatusSeeOther)
	default:
		http.NotFound(w, r)
	}
}
