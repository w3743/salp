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
<html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Salp · 签名 Web 应用</title>
<style>:root{--bg:#f6f7f9;--surf:#fff;--surf-2:#f0f2f5;--bd:#e2e5ea;--tx:#111827;--muted:#6b7280;--pri:#1d4ed8;--pri-h:#1e40af;--err:#b91c1c;--mono:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;--sans:-apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","Microsoft YaHei",sans-serif}@media(prefers-color-scheme:dark){:root{--bg:#0f1115;--surf:#171a21;--surf-2:#1f242d;--bd:#2a303c;--tx:#e5e7eb;--muted:#9ca3af;--pri:#3b82f6;--pri-h:#2563eb;--err:#ef4444}}*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--tx);font:14px/1.5 var(--sans)}.wrap{max-width:680px;margin:24px auto;padding:0 16px;display:flex;flex-direction:column;gap:14px}.head{display:flex;align-items:center;justify-content:space-between;gap:12px}h1{margin:0;font-size:16px}h2{margin:0 0 10px;font-size:14px}.panel{background:var(--surf);border:1px solid var(--bd);border-radius:6px;padding:14px 16px}.muted{color:var(--muted);font-size:12px;margin:0 0 12px}label{display:block;font-size:12px;color:var(--muted);margin:10px 0 4px}input[type=text],input[type=file]{width:100%;border:1px solid var(--bd);background:var(--surf);color:var(--tx);border-radius:5px;padding:7px 9px;font:inherit}input[type=text]{font-family:var(--mono);font-size:12px}.btn{display:inline-block;border:1px solid var(--bd);background:var(--surf);color:var(--tx);border-radius:5px;padding:6px 12px;font:inherit;cursor:pointer;text-decoration:none}.btn:hover{background:var(--surf-2)}.btn-pri{background:var(--pri);border-color:var(--pri);color:#fff;margin-top:12px}.btn-pri:hover{background:var(--pri-h)}.btn-err{color:var(--err);border-color:var(--err);padding:4px 9px;font-size:12px}ul{list-style:none;margin:0;padding:0;display:flex;flex-direction:column;gap:8px}li{display:flex;align-items:center;justify-content:space-between;gap:12px;padding:9px 12px;border:1px solid var(--bd);border-radius:5px}li a{color:var(--pri);font-weight:600;text-decoration:none}li a:hover{text-decoration:underline}li small{color:var(--muted);font-family:var(--mono);margin-left:6px}.empty{justify-content:center;color:var(--muted);border-style:dashed}</style></head>
<body><main class="wrap"><div class="head"><h1>签名 Web 应用</h1><a class="btn" href="/">返回控制台</a></div>
<section class="panel"><h2>安装新应用</h2><p class="muted">下载应用包后，请从独立可信渠道核对发布者公钥，验签通过后才会安装。</p>
<form method="post" action="/apps/install" enctype="multipart/form-data">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<label>应用包（.json）</label><input type="file" name="package" accept=".json,application/json" required>
<label>发布者 Ed25519 公钥（64 位十六进制）</label><input type="text" name="publisher" minlength="64" maxlength="64" placeholder="64 位十六进制公钥" required autocomplete="off">
<button class="btn btn-pri">验签并安装</button></form></section>
<section class="panel"><h2>已安装应用</h2><ul>{{range .Apps}}<li><div><a href="/apps/open/{{.ID}}">{{.Name}}</a><small>{{.Version}}</small></div>
<form method="post" action="/apps/remove"><input type="hidden" name="csrf" value="{{$.CSRF}}"><input type="hidden" name="id" value="{{.ID}}"><button class="btn btn-err">卸载</button></form></li>{{else}}<li class="empty">还未安装签名 Web 应用</li>{{end}}</ul></section></main></body></html>`))

var webAppFrame = template.Must(template.New("app").Parse(`<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{{.Name}} · Salp</title>
<style>:root{--bg:#f6f7f9;--surf:#fff;--bd:#e2e5ea;--tx:#111827;--muted:#6b7280;--pri:#1d4ed8}@media(prefers-color-scheme:dark){:root{--bg:#0f1115;--surf:#171a21;--bd:#2a303c;--tx:#e5e7eb;--muted:#9ca3af;--pri:#3b82f6}}*{box-sizing:border-box}html,body{margin:0;height:100%;background:var(--bg);color:var(--tx);font:14px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","Microsoft YaHei",sans-serif;display:flex;flex-direction:column}header{padding:10px 16px;background:var(--surf);border-bottom:1px solid var(--bd);display:flex;align-items:center;justify-content:space-between;gap:12px}header a{color:var(--pri);text-decoration:none}header a:hover{text-decoration:underline}.meta{color:var(--muted);font-size:12px}iframe{flex:1;width:100%;border:0;background:#fff}</style></head>
<body><header><div><a href="/apps/">‹ Web 应用</a> · <strong>{{.Name}}</strong> <span class="meta">{{.Version}}</span></div><span class="meta">第三方沙箱应用</span></header>
<iframe sandbox referrerpolicy="no-referrer" title="{{.Name}}" srcdoc="{{.HTML}}"></iframe></body></html>`))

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
