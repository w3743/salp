package im

import (
	"bytes"
	"compress/gzip"
	"embed"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"
)

//go:embed ui/index.html ui/im.css ui/im.js
var workspaceFS embed.FS

type uiAsset struct {
	raw, zipped []byte
	media       string
}

var uiAssets = loadUI()

func loadUI() map[string]uiAsset {
	assets := make(map[string]uiAsset)
	for _, spec := range [][3]string{{"/", "index.html", "text/html"}, {"/assets/im.css", "im.css", "text/css"}, {"/assets/im.js", "im.js", "text/javascript"}} {
		raw, err := workspaceFS.ReadFile("ui/" + spec[1])
		if err != nil {
			panic(err)
		}
		var buf bytes.Buffer
		zw, _ := gzip.NewWriterLevel(&buf, gzip.BestCompression)
		_, _ = zw.Write(raw)
		_ = zw.Close()
		assets[spec[0]] = uiAsset{raw, buf.Bytes(), spec[2] + "; charset=utf-8"}
	}
	return assets
}

// ServeWorkspace is mounted only by the node's IM origin guard, not by the public plugin gateway.
func (s *Service) ServeWorkspace(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
	if a, ok := uiAssets[r.URL.Path]; ok && (r.Method == "GET" || r.Method == "HEAD") {
		w.Header().Set("Content-Type", a.media)
		w.Header().Set("Vary", "Accept-Encoding")
		content := a.raw
		for _, item := range strings.Split(r.Header.Get("Accept-Encoding"), ",") {
			if strings.EqualFold(strings.TrimSpace(item), "gzip") {
				w.Header().Set("Content-Encoding", "gzip")
				content = a.zipped
				break
			}
		}
		w.Header().Set("Content-Length", fmt.Sprint(len(content)))
		if r.Method == "GET" {
			_, _ = w.Write(content)
		}
		return
	}
	switch {
	case r.Method == "GET" && r.URL.Path == "/api/bootstrap":
		s.workspaceState(w)
	case r.Method == "GET" && r.URL.Path == "/api/events":
		s.workspaceEvents(w, r)
	case r.Method == "POST" && r.URL.Path == "/api/groups/create":
		s.ServeHTTP(w, r)
	case r.Method == "POST" && (r.URL.Path == "/api/im/offline/send" || r.URL.Path == "/api/im/offline/sync"):
		s.ServeOfflineAPI(w, r)
	default:
		http.NotFound(w, r)
	}
}

type uiGroup struct {
	ID       string         `json:"group_id"`
	Name     string         `json:"name"`
	Epoch    uint64         `json:"epoch"`
	Members  []string       `json:"members"`
	Messages []GroupMessage `json:"messages"`
}

func (s *Service) workspaceState(w http.ResponseWriter) {
	self := "local"
	if s.ident != nil {
		self = s.ident.PeerID
	}
	s.mu.RLock()
	groups := make([]uiGroup, 0, len(s.groups))
	for _, g := range s.groups {
		members := make([]string, 0, len(g.Members))
		for id, active := range g.Members {
			if active {
				members = append(members, id)
			}
		}
		sort.Strings(members)
		groups = append(groups, uiGroup{g.GroupID, g.Name, g.Epoch, members, append([]GroupMessage{}, g.Messages...)})
	}
	dms := append([]DMRecord{}, s.dms...)
	peers := []string{}
	ready := s.offline != nil
	if ready {
		for id := range s.offline.peers {
			peers = append(peers, id)
		}
	}
	s.mu.RUnlock()
	sort.Strings(peers)
	sort.Slice(groups, func(i, j int) bool { return groups[i].ID < groups[j].ID })
	writeIMJSON(w, map[string]any{"self": self, "offline_ready": ready, "peers": peers, "groups": groups, "dms": dms})
}

func (s *Service) notifyLocked() {
	if s.changed != nil {
		close(s.changed)
	}
	s.changed = make(chan struct{})
}

func (s *Service) workspaceEvents(w http.ResponseWriter, r *http.Request) {
	f, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unavailable", http.StatusServiceUnavailable)
		return
	}
	select {
	case s.viewers <- struct{}{}:
		defer func() { <-s.viewers }()
	default:
		http.Error(w, "stream limit", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	t := time.NewTicker(20 * time.Second)
	defer t.Stop()
	const event = "event: state\ndata: changed\n\n"
	for {
		s.mu.RLock()
		next := s.changed
		s.mu.RUnlock()
		if _, err := fmt.Fprint(w, event); err != nil {
			return
		}
		f.Flush()
		select {
		case <-r.Context().Done():
			return
		case <-next:
		case <-t.C:
		}
	}
}
