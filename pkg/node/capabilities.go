package node

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"github.com/w3743/salp/pkg/cas"
	"net/http"
	"strings"
	"time"
)

func (d *Node) handleTokens(w http.ResponseWriter, r *http.Request) {
	a := d.auth
	if a == nil {
		http.Error(w, "token store unavailable", 503)
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	active := make([]grant, 0, len(a.grants))
	for _, g := range a.grants {
		if time.Now().Before(g.Expires) {
			active = append(active, g)
		}
	}
	switch r.Method {
	case "GET":
		for i := range active {
			active[i].Hash = ""
		}
		writeJSON(w, active)
	case "POST":
		var req struct {
			Name   string   `json:"name"`
			Scopes []string `json:"scopes"`
			TTL    string   `json:"ttl"`
		}
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192))
		dec.DisallowUnknownFields()
		if dec.Decode(&req) != nil || !validName.MatchString(req.Name) || len(req.Scopes) == 0 || len(req.Scopes) > 24 {
			http.Error(w, "invalid token request", 400)
			return
		}
		ttl, err := time.ParseDuration(req.TTL)
		if err != nil || ttl < time.Second || ttl > 30*24*time.Hour {
			http.Error(w, "ttl must be 1s to 720h", 400)
			return
		}
		for _, s := range req.Scopes {
			if !scopeValid(s) {
				http.Error(w, "invalid scope", 400)
				return
			}
		}
		if len(active) >= 1024 {
			http.Error(w, "too many active tokens", 409)
			return
		}
		token, err := randomSecret()
		if err != nil {
			http.Error(w, "token generation failure", 500)
			return
		}
		hash := tokenHash(token)
		g := grant{ID: hash[:24], Name: req.Name, Scopes: req.Scopes, Expires: time.Now().UTC().Add(ttl), Hash: hash}
		active = append(active, g)
		if err = a.save(active); err != nil {
			http.Error(w, "cannot persist token", 500)
			return
		}
		a.grants = active
		g.Hash = ""
		writeJSON(w, struct {
			grant
			Token string `json:"token"`
		}{g, token})
	case "DELETE":
		var req struct {
			ID string `json:"id"`
		}
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req) != nil {
			http.Error(w, "invalid token id", 400)
			return
		}
		for i, g := range active {
			if g.ID == req.ID {
				active = append(active[:i], active[i+1:]...)
				if err := a.save(active); err != nil {
					http.Error(w, "cannot persist revocation", 500)
					return
				}
				a.grants = active
				writeJSON(w, map[string]bool{"revoked": true})
				return
			}
		}
		http.Error(w, "token not found", 404)
	default:
		http.Error(w, "method not allowed", 405)
	}
}
func (d *Node) handleCapabilities(w http.ResponseWriter, r *http.Request) {
	if r.Method != "GET" {
		http.Error(w, "method not allowed", 405)
		return
	}
	g := requestGrant(r)
	writeJSON(w, map[string]any{"scopes": g.Scopes, "mode": d.cfg.Mode, "role": d.cfg.Role, "plugin_tools": d.pluginTools(g)})
}
func (d *Node) handleAgentCAS(w http.ResponseWriter, r *http.Request) {
	hash := strings.TrimPrefix(r.URL.Path, "/api/cas/")
	if !cas.ValidHash(hash) || strings.ToLower(hash) != hash {
		http.Error(w, "invalid SHA-256", 400)
		return
	}
	switch r.Method {
	case "GET":
		b, err := d.agentCAS.GetBlock(hash)
		if err != nil {
			http.Error(w, "block not found", 404)
			return
		}
		writeJSON(w, map[string]any{"sha256": hash, "data_base64": b, "size": len(b)})
	case "PUT":
		var req struct {
			Data []byte `json:"data_base64"`
		}
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, int64(cas.DefaultBlockSize)*2+4096)).Decode(&req) != nil || req.Data == nil || len(req.Data) > cas.DefaultBlockSize {
			http.Error(w, "invalid block", 400)
			return
		}
		h := sha256.Sum256(req.Data)
		expected, _ := hex.DecodeString(hash)
		if !bytes.Equal(h[:], expected) {
			http.Error(w, "block hash mismatch", 400)
			return
		}
		if _, err := d.agentCAS.PutBlock(req.Data); err != nil {
			http.Error(w, "cannot store block", 500)
			return
		}
		writeJSON(w, map[string]any{"sha256": hash, "size": len(req.Data)})
	default:
		http.Error(w, "method not allowed", 405)
	}
}
