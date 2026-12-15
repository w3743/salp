package node

import (
	"github.com/w3743/salp/pkg/pluginhost/pb"
	"github.com/w3743/salp/plugins/webui"
	"html"
	"html/template"
	"log"
	"net/http"
	"strings"
)

func (d *Node) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	data := struct {
		PeerID    string
		Plugins   []*pb.PluginRecord
		Community []*pb.CommunityIndexEntry
		CSRF      string
	}{PeerID: d.ident.PeerID, Plugins: d.manager.List(), Community: d.community.List(), CSRF: d.csrf}
	if err := indexTemplate.Execute(w, data); err != nil {
		log.Printf("render: %v", err)
	}
}

func (d *Node) syncShellMounts() {
	sh := d.shell
	if sh == nil {
		return
	}
	active := make(map[string]bool)
	for _, rec := range d.manager.List() {
		id := strings.ToLower(rec.GetPluginId())
		active[id] = true
		already := false
		for _, m := range sh.ListMounted() {
			if m.PluginID == id {
				already = true
				break
			}
		}
		if already {
			continue
		}
		rCopy := rec
		_ = sh.Mount(webui.MountedPlugin{
			PluginID:    id,
			Name:        rCopy.GetManifest().GetName(),
			Version:     rCopy.GetVersion(),
			TrustTier:   rCopy.GetTrustTier(),
			PublisherFP: webui.PublisherFingerprint(rCopy.GetManifest().GetPublisherPubkey()),
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				_, _ = w.Write([]byte("<!doctype html><html><body><h2>" + html.EscapeString(rCopy.GetManifest().GetName()) + " (" + html.EscapeString(rCopy.GetVersion()) + ")</h2></body></html>"))
			}),
		})
	}
	for _, m := range sh.ListMounted() {
		if !active[m.PluginID] && !d.staticMounts[m.PluginID] {
			sh.Unmount(m.PluginID)
		}
	}
}

var indexTemplate = template.Must(template.New("index").Funcs(template.FuncMap{
	"tierLabel":   webui.TierLabel,
	"tierBadge":   webui.TierBadgeClass,
	"fingerprint": webui.PublisherFingerprint,
}).Parse(`<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8"><title>樽海鞘 Salp</title>
<style>
body{font-family:system-ui,sans-serif;margin:0;background:#f5f7fa;color:#1f2933}
header{background:#12263f;color:#fff;padding:14px 24px;display:flex;justify-content:space-between}
main{padding:24px;max-width:1000px;margin:0 auto}
.card{background:#fff;border-radius:10px;padding:18px;margin-bottom:18px;box-shadow:0 1px 3px rgba(0,0,0,.08)}
.badge-official{background:#1f7a4d;color:#fff;padding:2px 8px;border-radius:999px;font-size:12px}
.badge-unofficial{background:#8a4b08;color:#fff;padding:2px 8px;border-radius:999px;font-size:12px}
table{width:100%;border-collapse:collapse}th,td{text-align:left;padding:8px;border-bottom:1px solid #e5e7eb}
.small{font-size:12px;color:#6b7280}
</style></head><body>
<header><strong>樽海鞘 Salp 控制台</strong><span><a href="/p/" style="color:#93c5fd;margin-right:12px">插件工作区</a> 节点 {{.PeerID}}</span></header>
<main>
<div class="card"><h2>官方协作工作区</h2>
<p><a href="/p/im/">即时通讯 / 群聊</a> · <a href="/p/voice/">低延迟语音</a> · <a href="/p/drive/">加密云盘</a> · <a href="/p/ledger/">贡献值账本</a></p>
</div>
<div class="card"><h2>插件市场</h2>
<p class="small">以下「官方 / 非官方」标志由底座宿主直接渲染，插件前端无法伪造。</p>
<table><thead><tr><th>插件</th><th>版本</th><th>来源</th><th>发布者指纹</th><th>权限</th></tr></thead><tbody>
{{range .Plugins}}<tr>
<td>{{.Manifest.Name}} <span class="small">({{.PluginId}})</span></td>
<td>{{.Version}}</td>
<td><span class="{{tierBadge .TrustTier}}">{{tierLabel .TrustTier}}</span></td>
<td class="small">{{fingerprint .Manifest.PublisherPubkey}}</td>
<td class="small">{{range .GrantedCapabilities}}{{.Type}}:{{.Scope}} {{end}}</td>
</tr>{{else}}<tr><td colspan="5">尚未安装插件</td></tr>{{end}}
</tbody></table>
</div>
<div class="card"><h2>社区插件（非官方）</h2>
<p class="small">社区索引由已入网发布者签名；以下列表同样由宿主渲染，非官方插件无法伪造官方标志。</p>
<table><thead><tr><th>插件</th><th>版本</th><th>来源</th><th>发布者指纹</th><th>体积</th><th>权限</th><th>操作</th></tr></thead><tbody>
{{range .Community}}<tr>
<td>{{.Manifest.Name}} <span class="small">({{.Manifest.PluginId}})</span></td>
<td>{{.Manifest.Version}}</td>
<td><span class="badge-unofficial">非官方</span></td>
<td class="small">{{fingerprint .Manifest.PublisherPubkey}}</td>
<td class="small">{{.Manifest.ArtifactSize}} B</td>
<td class="small">{{range .Manifest.Capabilities}}{{.Type}}:{{.Scope}} {{end}}</td>
<td><form method="post" action="/api/community/install">
<input type="hidden" name="csrf" value="{{$.CSRF}}">
<input type="hidden" name="plugin_id" value="{{.Manifest.PluginId}}">
<input type="hidden" name="version" value="{{.Manifest.Version}}">
<button type="submit">安装</button></form></td>
</tr>{{else}}<tr><td colspan="7">暂无社区插件索引条目</td></tr>{{end}}
</tbody></table>
</div>
</main></body></html>`))
