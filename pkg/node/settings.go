package node

import (
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"

	"github.com/w3743/salp/pkg/autostart"
)

func (d *Node) handleDesktopSettings(w http.ResponseWriter, r *http.Request) {
	exe, err := os.Executable()
	if err != nil {
		http.Error(w, "cannot locate Salp executable", http.StatusInternalServerError)
		return
	}
	exe, err = filepath.Abs(exe)
	if err != nil {
		http.Error(w, "cannot resolve Salp executable", http.StatusInternalServerError)
		return
	}
	item := autostart.Item{ExecPath: exe, Args: d.cfg.DesktopStartupArgs}
	switch {
	case r.URL.Path == "/api/settings" && r.Method == http.MethodGet:
		// CLI administrators may read status but only the same-origin browser
		// bootstrap receives the token used by the desktop console.
		info, err := item.Status()
		out := map[string]any{"autostart": info, "listen": d.cfg.Listen, "data_dir": d.cfg.DataDir}
		if err != nil {
			out["autostart_error"] = "无法读取当前用户的自启设置"
		}
		if addr, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr); ok {
			out["listen"] = addr.String()
		}
		if r.Header.Get("X-Salp-Console") == "1" && r.Header.Get("Authorization") == "" {
			out["csrf"] = d.csrf
		}
		writeJSON(w, out)
	case r.URL.Path == "/api/settings/autostart" && r.Method == http.MethodPost:
		var req struct {
			Enabled *bool `json:"enabled"`
		}
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 512))
		dec.DisallowUnknownFields()
		if dec.Decode(&req) != nil || req.Enabled == nil || dec.Decode(new(any)) != io.EOF {
			http.Error(w, "expected enabled boolean", http.StatusBadRequest)
			return
		}
		info, err := item.Set(*req.Enabled)
		if err != nil {
			http.Error(w, "无法修改当前用户的自启设置", http.StatusInternalServerError)
			return
		}
		writeJSON(w, map[string]any{"autostart": info})
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}
