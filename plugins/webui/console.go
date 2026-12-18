package webui

import (
	"bytes"
	"compress/gzip"
	"embed"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
)

//go:embed console/index.html console/theme.css console/app.css console/app.min.js console/network.html console/network.js
//go:generate npx --yes --package=terser@5.44.1 terser console/app.js --compress passes=3 --mangle --output console/app.min.js
var consoleFS embed.FS

type cachedAsset struct {
	contentType string
	raw         []byte
	gz          []byte
}

var (
	consoleOnce   sync.Once
	consoleAssets map[string]cachedAsset
)

// trimStaticAsset safely strips leading/trailing line whitespace and standalone
// comment lines without touching string literals, keeping binary and wire size minimal.
func trimStaticAsset(raw []byte, kind string) []byte {
	lines := strings.Split(string(raw), "\n")
	var out strings.Builder
	out.Grow(len(raw))
	for _, line := range lines {
		t := strings.TrimSpace(line)
		if t == "" {
			continue
		}
		if kind == "js" && strings.HasPrefix(t, "//") {
			continue
		}
		if kind == "html" && strings.HasPrefix(t, "<!--") && strings.HasSuffix(t, "-->") {
			continue
		}
		out.WriteString(t)
		if kind == "js" {
			out.WriteByte('\n')
		}
	}
	return []byte(out.String())
}

func initConsoleAssets() {
	consoleOnce.Do(func() {
		specs := []struct {
			route string
			file  string
			ct    string
			kind  string
		}{
			{"/", "console/index.html", "text/html; charset=utf-8", "html"},
			{"/_salp/theme.css", "console/theme.css", "text/css; charset=utf-8", "css"},
			{"/assets/app.css", "console/app.css", "text/css; charset=utf-8", "css"},
			{"/assets/app.js", "console/app.min.js", "application/javascript; charset=utf-8", "js"},
			{"/network/setup", "console/network.html", "text/html; charset=utf-8", "html"},
			{"/assets/network.js", "console/network.js", "application/javascript; charset=utf-8", "js"},
		}
		consoleAssets = make(map[string]cachedAsset, len(specs))
		for _, sp := range specs {
			raw, err := consoleFS.ReadFile(sp.file)
			if err != nil {
				continue
			}
			min := trimStaticAsset(raw, sp.kind)
			var buf bytes.Buffer
			zw, _ := gzip.NewWriterLevel(&buf, gzip.BestCompression)
			_, _ = zw.Write(min)
			_ = zw.Close()
			consoleAssets[sp.route] = cachedAsset{
				contentType: sp.ct,
				raw:         min,
				gz:          buf.Bytes(),
			}
		}
	})
}

// ServeConsole serves the lightweight, zero-dependency Salp 2.0 host console
// on "/" and "/assets/*". It enforces strict CSP (no inline script/style) and
// pre-compressed gzip responses for minimal transfer size.
func (s *Shell) ServeConsole(w http.ResponseWriter, r *http.Request) {
	serveConsoleAsset(w, r)
}

func ServeTheme(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/_salp/theme.css" {
		http.NotFound(w, r)
		return
	}
	serveConsoleAsset(w, r)
}

func serveConsoleAsset(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	initConsoleAssets()
	asset, ok := consoleAssets[r.URL.Path]
	if !ok {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self'; script-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Type", asset.contentType)
	w.Header().Set("Vary", "Accept-Encoding")
	if r.URL.Path != "/" {
		w.Header().Set("Cache-Control", "public, max-age=300")
	} else {
		w.Header().Set("Cache-Control", "no-cache")
	}
	if strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") && len(asset.gz) > 0 {
		w.Header().Set("Content-Encoding", "gzip")
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodGet {
			_, _ = w.Write(asset.gz)
		}
		return
	}
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		_, _ = w.Write(asset.raw)
	}
}

// ServeMountedPlugins returns the list of currently mounted plugin UI routes
// for the host console overview and plugin launcher.
func (s *Shell) ServeMountedPlugins(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	mounted := s.ListMounted()
	type item struct {
		PluginID    string `json:"plugin_id"`
		Name        string `json:"name"`
		Version     string `json:"version"`
		TrustTier   int32  `json:"trust_tier"`
		PublisherFP string `json:"publisher_fp"`
	}
	out := make([]item, 0, len(mounted))
	for _, m := range mounted {
		out = append(out, item{
			PluginID:    m.PluginID,
			Name:        m.Name,
			Version:     m.Version,
			TrustTier:   int32(m.TrustTier),
			PublisherFP: m.PublisherFP,
		})
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"plugins": out})
}
