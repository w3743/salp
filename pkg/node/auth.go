package node

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

type grant struct {
	ID      string    `json:"id"`
	Name    string    `json:"name"`
	Scopes  []string  `json:"scopes"`
	Expires time.Time `json:"expires_at"`
	Hash    string    `json:"hash,omitempty"`
}
type agentAuth struct {
	mu         sync.Mutex
	dir, admin string
	grants     []grant
}
type principalKey struct{}

var validName = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)

func randomSecret() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
func tokenHash(s string) string { b := sha256.Sum256([]byte(s)); return hex.EncodeToString(b[:]) }
func sameSecret(a, b string) bool {
	return b != "" && subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}
func openAgentAuth(data string) (*agentAuth, error) {
	a := &agentAuth{dir: filepath.Join(data, "agent"), admin: os.Getenv("SALP_ADMIN_TOKEN")}
	if err := os.MkdirAll(a.dir, 0700); err != nil {
		return nil, err
	}
	f := filepath.Join(a.dir, "admin-token")
	if a.admin == "" {
		if b, err := os.ReadFile(f); err == nil {
			a.admin = strings.TrimSpace(string(b))
		} else if !os.IsNotExist(err) {
			return nil, err
		} else {
			s, e := randomSecret()
			if e != nil {
				return nil, e
			}
			w, e := os.OpenFile(f, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
			if e != nil {
				return nil, e
			}
			_, e = w.WriteString(s + "\n")
			c := w.Close()
			if e != nil {
				return nil, e
			}
			if c != nil {
				return nil, c
			}
			a.admin = s
		}
	}
	if len(a.admin) < 32 || strings.ContainsAny(a.admin, " \r\n\t") {
		return nil, errors.New("invalid administrator token")
	}
	if b, err := os.ReadFile(filepath.Join(a.dir, "tokens.json")); err == nil {
		if err = json.Unmarshal(b, &a.grants); err != nil {
			return nil, err
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	return a, nil
}
func (a *agentAuth) save(grants []grant) error {
	b, err := json.MarshalIndent(grants, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(a.dir, ".tokens-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(f.Name(), filepath.Join(a.dir, "tokens.json"))
}
func (a *agentAuth) authenticate(token string) grant {
	if a == nil || token == "" {
		return grant{}
	}
	if sameSecret(token, a.admin) {
		return grant{ID: "admin", Name: "administrator", Scopes: []string{"admin"}}
	}
	hash := tokenHash(token)
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, g := range a.grants {
		if time.Now().Before(g.Expires) && sameSecret(hash, g.Hash) {
			g.Hash = ""
			return g
		}
	}
	return grant{}
}
func (g grant) allows(scope string) bool {
	for _, s := range g.Scopes {
		if s == "admin" || s == scope {
			return true
		}
	}
	return false
}
func (g grant) mayInvoke() bool {
	if g.allows("plugin:invoke") {
		return true
	}
	for _, s := range g.Scopes {
		if strings.HasPrefix(s, "plugin:invoke:") {
			return true
		}
	}
	return false
}
func requestGrant(r *http.Request) grant { g, _ := r.Context().Value(principalKey{}).(grant); return g }
func scopeValid(s string) bool {
	switch s {
	case "readonly", "network", "cas", "plugin:manage", "plugin:invoke", "recovery":
		return true
	}
	prefix := "plugin:invoke:"
	return strings.HasPrefix(s, prefix) && validName.MatchString(strings.TrimPrefix(s, prefix))
}
func loopbackListen(addr string) bool {
	h, _, err := net.SplitHostPort(addr)
	return err == nil && net.ParseIP(h).IsLoopback()
}
func localHost(s string) bool {
	h := s
	if host, _, err := net.SplitHostPort(s); err == nil {
		h = host
	}
	h = strings.Trim(h, "[]")
	return strings.EqualFold(h, "localhost") || strings.EqualFold(h, "console.salp.localhost") || net.ParseIP(h).IsLoopback()
}
func methodScope(method, p string) string {
	switch {
	case method == "GET" && (p == "/api/status" || p == "/api/account" || p == "/api/netgrade" || p == "/api/traffic" || p == "/api/plugins" || p == "/api/mounted-plugins" || p == "/api/community-index" || p == "/api/official-index" || p == "/api/plugin-revocations" || p == "/api/capabilities" || p == "/api/fallback/check"):
		return "readonly"
	case method == "POST" && (p == "/api/traffic" || p == "/api/join"):
		return "network"
	case (method == "PUT" || method == "GET") && strings.HasPrefix(p, "/api/cas/"):
		return "cas"
	case method == "POST" && (p == "/api/plugins/install" || p == "/api/plugins/action" || p == "/api/community/install"):
		return "plugin:manage"
	case method == "POST" && p == "/api/plugins/invoke":
		return "plugin:invoke"
	case method == "POST" && p == "/api/fallback/recover":
		return "recovery"
	default:
		return "admin"
	}
}

func (d *Node) secure(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		h := r.Header.Get("Authorization")
		origin := r.Header.Get("Origin")
		if p != "/" && (r.URL.RawPath != "" || strings.Contains(p, "\\") || path.Clean(strings.TrimSuffix(p, "/")) != strings.TrimSuffix(p, "/")) {
			http.Error(w, "invalid path", 400)
			return
		}
		host := r.Host
		if name, _, err := net.SplitHostPort(host); err == nil {
			host = name
		}
		if strings.EqualFold(host, "im.salp.localhost") {
			client, _, _ := net.SplitHostPort(r.RemoteAddr)
			if !net.ParseIP(client).IsLoopback() || h != "" || r.Header.Get("Sec-Fetch-Site") == "cross-site" ||
				(origin != "" && origin != "http://"+r.Host) ||
				(r.Method != http.MethodGet && r.Method != http.MethodHead && origin == "") {
				http.Error(w, "IM requires its local origin", http.StatusForbidden)
				return
			}
			if d.imWorkspace == nil {
				http.NotFound(w, r)
				return
			}
			d.imWorkspace.ServeHTTP(w, r)
			return
		}

		if p == "/p/im" || strings.HasPrefix(p, "/p/im/") || strings.HasPrefix(p, "/api/im/offline/") {
			client, _, _ := net.SplitHostPort(r.RemoteAddr)
			if !localHost(r.Host) || !net.ParseIP(client).IsLoopback() || r.Header.Get("Sec-Fetch-Site") == "cross-site" {
				http.Error(w, "IM requires a local console", http.StatusForbidden)
				return
			}
			w.Header().Set("Cache-Control", "no-store")
		}
		if !strings.HasPrefix(p, "/api/") {
			if h != "" {
				http.Error(w, "agent token is limited to the local API", 403)
				return
			}
			if localHost(r.Host) {
				w.Header().Set("X-Content-Type-Options", "nosniff")
				if p == "/" {
					w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
					w.Header().Set("Cache-Control", "no-store")
				}
			}
			next.ServeHTTP(w, r)
			return
		}
		if !localHost(r.Host) {
			http.Error(w, "local API requires loopback Host", 403)
			return
		}
		if origin != "" {
			u, err := url.Parse(origin)
			if err != nil || u.Scheme != "http" || !strings.EqualFold(u.Host, r.Host) {
				http.Error(w, "invalid Origin", 403)
				return
			}
		}
		if p == "/api/settings" || p == "/api/settings/autostart" {
			client, _, _ := net.SplitHostPort(r.RemoteAddr)
			if d.cfg.Mode != "desktop" || !net.ParseIP(client).IsLoopback() {
				http.NotFound(w, r)
				return
			}
			if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" && site != "none" {
				http.Error(w, "settings require the local desktop console", http.StatusForbidden)
				return
			}
			if p == "/api/settings" && r.Method == http.MethodGet && r.Header.Get("X-Salp-Console") == "1" && h == "" {
				w.Header().Set("Cache-Control", "no-store")
				next.ServeHTTP(w, r)
				return
			}
		}
		method := r.Method
		if method == "HEAD" {
			method = "GET"
		}
		scope := methodScope(method, p)
		token, ok := strings.CutPrefix(h, "Bearer ")
		var g grant
		if ok {
			g = d.auth.authenticate(token)
		}
		if h == "" && d.cfg.Mode == "desktop" && method != "GET" {
			csrf := r.Header.Get("X-Salp-CSRF")
			if p == "/api/community/install" && strings.HasPrefix(r.Header.Get("Content-Type"), "application/x-www-form-urlencoded") {
				r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
				if err := r.ParseForm(); err == nil {
					csrf = r.PostForm.Get("csrf")
				}
			}
			if source, _, _ := net.SplitHostPort(r.RemoteAddr); net.ParseIP(source).IsLoopback() && sameSecret(csrf, d.csrf) {
				g = grant{ID: "desktop", Name: "local-webui", Scopes: []string{"admin"}}
			}
		}
		w.Header().Set("Cache-Control", "no-store")
		// Older local readers may fetch only the existing public indexes/status.
		if h == "" && method == "GET" && scope == "readonly" && p != "/api/capabilities" && p != "/api/fallback/check" {
			next.ServeHTTP(w, r)
			return
		}
		if h == "" && method == "GET" && strings.HasPrefix(p, "/api/chunks/") {
			next.ServeHTTP(w, r)
			return
		}
		out := &statusWriter{ResponseWriter: w}
		started := time.Now()
		if method != "GET" || p == "/api/plugins/invoke" {
			defer func() {
				code := out.status
				if code == 0 {
					code = 200
				}
				d.auditEvent(g, scope, method, p, code, time.Since(started))
			}()
		}
		if g.ID == "" {
			http.Error(out, "invalid or missing bearer credential", 401)
			return
		}
		if p != "/api/capabilities" && !g.allows(scope) && !(scope == "plugin:invoke" && g.mayInvoke()) {
			http.Error(out, "token scope denied", 403)
			return
		}
		dry := r.URL.Query().Get("dry_run") == "true"
		if !g.allows("admin") {
			if p == "/api/join" && !dry {
				http.Error(out, "owner approval required to join a network", 428)
				return
			}
			if scope == "recovery" && !dry {
				http.Error(out, "owner approval required for recovery", 428)
				return
			}
			if p == "/api/plugins/install" && !dry {
				http.Error(out, "local paths require administrator; use signed community index", 428)
				return
			}
			if p == "/api/plugins/action" {
				raw, err := io.ReadAll(http.MaxBytesReader(out, r.Body, 64<<10))
				var req struct {
					ID     string `json:"id"`
					Action string `json:"action"`
				}
				if err != nil || json.Unmarshal(raw, &req) != nil || req.ID == "" {
					http.Error(out, "invalid plugin action", 400)
					return
				}
				rec, found := d.manager.Get(req.ID)
				if !found {
					http.Error(out, "plugin not found", 404)
					return
				}
				if rec.GetTrustTier().String() != "TRUST_TIER_COMMUNITY" {
					http.Error(out, "only community plugins can be managed", 403)
					return
				}
				r.Body = io.NopCloser(strings.NewReader(string(raw)))
			}
		}
		if dry {
			switch p {
			case "/api/traffic", "/api/join", "/api/plugins/action", "/api/plugins/install", "/api/fallback/recover":
			default:
				http.Error(out, "dry-run unavailable", 400)
				return
			}
			if p == "/api/plugins/install" || p == "/api/plugins/action" || p == "/api/fallback/recover" {
				writeJSON(out, map[string]any{"dry_run": true, "action": p, "confirmation_required": p != "/api/plugins/action" && !g.allows("admin")})
				return
			}
		}
		next.ServeHTTP(out, r.WithContext(context.WithValue(r.Context(), principalKey{}, g)))
	})
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
		w.ResponseWriter.WriteHeader(code)
	}
}
func (w *statusWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.WriteHeader(200)
	}
	return w.ResponseWriter.Write(b)
}
