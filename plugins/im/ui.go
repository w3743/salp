package im

import (
	"net/http"
	"sort"
	"strings"
)

func (s *Service) ServeTerminal(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/bootstrap":
		s.workspaceState(w)
	case r.Method == http.MethodPost && r.URL.Path == "/groups/create":
		r = r.Clone(r.Context())
		r.URL.Path = "/api/groups/create"
		s.ServeHTTP(w, r)
	case r.Method == http.MethodPost && r.URL.Path == "/groups/send":
		r = r.Clone(r.Context())
		r.URL.Path = "/api/groups/send"
		s.ServeHTTP(w, r)
	case r.Method == http.MethodPost && r.URL.Path == "/groups/send-image":
		r = r.Clone(r.Context())
		r.URL.Path = "/api/groups/send-image"
		s.ServeHTTP(w, r)
	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/media/"):
		r = r.Clone(r.Context())
		r.URL.Path = "/api" + r.URL.Path
		s.ServeHTTP(w, r)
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
