package node

import (
	"github.com/w3743/salp/plugins/webui"
	"html"
	"net/http"
	"strings"
)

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
