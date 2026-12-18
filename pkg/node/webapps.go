package node

import (
	"errors"
	"html/template"
	"io"
	"net"
	"net/http"
	"os"
	"strings"

	"github.com/w3743/salp/pkg/pluginhost/webapp"
)

var webAppList = template.Must(template.New("apps").Parse(`<!doctype html>
<html lang="zh-CN"><meta charset=utf-8><title>Salp Web 应用</title>
<style>body{max-width:42rem;margin:3rem auto;padding:0 1rem;font:16px system-ui}label{display:block;margin:.7rem 0}input[type=text]{width:min(42rem,100%)}li{margin:.8rem 0}li form{display:inline;margin-left:1rem}</style>
<p><a href="/">‹ Salp 控制台</a></p><h1>签名 Web 应用</h1>
<p>下载应用包后，从独立可信的渠道核对发布者公钥。验签通过才会安装。</p>
<form method=post action="/apps/install" enctype="multipart/form-data">
<input type=hidden name=csrf value="{{.CSRF}}">
<label>应用包 <input type=file name=package accept=".json,application/json" required></label>
<label>发布者 Ed25519 公钥（64 个十六进制字符） <input type=text name=publisher minlength=64 maxlength=64 required autocomplete=off></label>
<button>验签并安装</button></form>
<h2>已安装</h2><ul>{{range .Apps}}<li><a href="/apps/open/{{.ID}}">{{.Name}}</a> <small>{{.Version}}</small>
<form method=post action="/apps/remove"><input type=hidden name=csrf value="{{$.CSRF}}"><input type=hidden name=id value="{{.ID}}"><button>卸载</button></form></li>{{else}}<li>还未安装应用</li>{{end}}</ul></html>`))

var webAppFrame = template.Must(template.New("app").Parse(`<!doctype html>
<html lang="zh-CN"><meta charset=utf-8><title>{{.Name}} · Salp</title>
<style>body{margin:0;font:16px system-ui}header{padding:.8rem 1rem;background:#e7edf8}iframe{width:100%;height:85vh;border:0}</style>
<header><a href="/apps/">‹ Web 应用</a> · {{.Name}} {{.Version}} · 第三方应用</header>
<iframe sandbox referrerpolicy="no-referrer" title="{{.Name}}" srcdoc="{{.HTML}}"></iframe></html>`))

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
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
	switch {
	case r.URL.Path == "/apps/" && (r.Method == http.MethodGet || r.Method == http.MethodHead):
		apps, err := d.webApps.List()
		if err != nil {
			http.Error(w, "cannot list installed apps", 500)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_ = webAppList.Execute(w, struct {
			CSRF string
			Apps []webapp.Manifest
		}{d.csrf, apps})
	case strings.HasPrefix(r.URL.Path, "/apps/open/") && (r.Method == http.MethodGet || r.Method == http.MethodHead):
		p, err := d.webApps.Open(strings.TrimPrefix(r.URL.Path, "/apps/open/"))
		if err != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_ = webAppFrame.Execute(w, struct{ Name, Version, HTML string }{p.Manifest.Name, p.Manifest.Version, string(p.HTML)})
	case r.URL.Path == "/apps/install" && r.Method == http.MethodPost:
		r.Body = http.MaxBytesReader(w, r.Body, webapp.MaxPackage+8192)
		if err := r.ParseMultipartForm(webapp.MaxPackage + 8192); err != nil {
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
		b, err := io.ReadAll(io.LimitReader(f, webapp.MaxPackage+1))
		if err != nil {
			http.Error(w, "cannot read app package", 400)
			return
		}
		if _, err := d.webApps.Install(b, strings.TrimSpace(r.PostForm.Get("publisher"))); err != nil {
			if errors.Is(err, webapp.ErrExists) {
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
	case r.URL.Path == "/apps/remove" && r.Method == http.MethodPost:
		r.Body = http.MaxBytesReader(w, r.Body, 4096)
		if err := r.ParseForm(); err != nil {
			http.Error(w, "invalid request", 400)
			return
		}
		if origin == "" || !sameSecret(r.PostForm.Get("csrf"), d.csrf) {
			http.Error(w, "invalid console request", 403)
			return
		}
		if err := d.webApps.Remove(r.PostForm.Get("id")); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				http.NotFound(w, r)
				return
			}
			http.Error(w, "cannot remove Web app", 500)
			return
		}
		http.Redirect(w, r, "/apps/", http.StatusSeeOther)
	default:
		http.NotFound(w, r)
	}
}
