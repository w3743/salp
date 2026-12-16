package node

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"github.com/w3743/salp/pkg/pluginhost"
	"github.com/w3743/salp/pkg/pluginhost/pb"
	"github.com/w3743/salp/pkg/pluginhost/wasm"
	"io"
	"net/http"
	"os"
	"regexp"
	"strings"
)

type pluginTool struct {
	Name        string          `json:"name"`
	ID          string          `json:"id"`
	Tool        string          `json:"tool"`
	Description string          `json:"description"`
	Schema      json.RawMessage `json:"input_schema"`
	Risk        string          `json:"risk"`
	entry       string
}

var toolIdentifier = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)

func (d *Node) pluginTools(g grant) []pluginTool {
	found := []pluginTool{}
	if !g.mayInvoke() {
		return found
	}
	for _, rec := range d.manager.List() {
		id, m := rec.GetPluginId(), rec.GetManifest()
		if !rec.GetEnabled() || rec.GetRuntimeType() != pb.RuntimeType_RUNTIME_WASM_SANDBOX || !validName.MatchString(id) || len(m.GetAgentTools()) == 0 {
			continue
		}
		tier, err := pluginhost.VerifyPluginPackage(m, "", d.trust)
		if err != nil || tier != rec.GetTrustTier() {
			continue
		}
		ns, label := "official.", "[Official Signed]"
		if tier == pb.TrustTier_TRUST_TIER_COMMUNITY {
			if !g.allows("plugin:invoke:" + id) {
				continue
			}
			ns, label = "community."+pluginhost.PublisherKeyPrefix(m.GetPublisherPubkey())+".", "[Community Unverified Sandbox]"
		} else if tier != pb.TrustTier_TRUST_TIER_OFFICIAL || (!g.allows("plugin:invoke") && !g.allows("plugin:invoke:"+id)) {
			continue
		}
		seen := map[string]bool{}
		for i, t := range m.GetAgentTools() {
			if i >= 16 {
				break
			}
			if !toolIdentifier.MatchString(t.GetName()) || !toolIdentifier.MatchString(t.GetEntry()) || t.GetEntry() == "salp_alloc" || len(t.GetDescription()) > 512 || len(t.GetInputSchema()) > 8192 || seen[t.GetName()] {
				continue
			}
			if t.GetRiskLevel() != "read" && t.GetRiskLevel() != "write" {
				continue
			}
			var schema struct {
				Type string `json:"type"`
			}
			if json.Unmarshal([]byte(t.GetInputSchema()), &schema) != nil || schema.Type != "object" {
				continue
			}
			seen[t.GetName()] = true
			found = append(found, pluginTool{Name: ns + id + "." + t.GetName(), ID: id, Tool: t.GetName(), Description: label + " " + t.GetDescription(), Schema: json.RawMessage(t.GetInputSchema()), Risk: t.GetRiskLevel(), entry: t.GetEntry()})
		}
	}
	return found
}

var toolSlots = make(chan struct{}, 4)

func (d *Node) handleAgentInvoke(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		http.Error(w, "method not allowed", 405)
		return
	}
	var req struct {
		ID        string          `json:"id"`
		Tool      string          `json:"tool"`
		Arguments json.RawMessage `json:"arguments"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 80<<10))
	dec.DisallowUnknownFields()
	if dec.Decode(&req) != nil || !strings.HasPrefix(strings.TrimSpace(string(req.Arguments)), "{") {
		http.Error(w, "invalid tool request", 400)
		return
	}
	for _, tool := range d.pluginTools(requestGrant(r)) {
		if tool.ID != req.ID || tool.Tool != req.Tool {
			continue
		}
		select {
		case toolSlots <- struct{}{}:
			defer func() { <-toolSlots }()
		default:
			http.Error(w, "tool capacity exhausted", 429)
			return
		}
		rec, ok := d.manager.Get(tool.ID)
		if !ok || !rec.GetEnabled() {
			break
		}
		// Recheck that the entry and its trust still correspond to the same record.
		manifest := rec.GetManifest()
		tier, err := pluginhost.VerifyPluginPackage(manifest, "", d.trust)
		if err != nil || tier != rec.GetTrustTier() {
			break
		}
		g := requestGrant(r)
		if tier == pb.TrustTier_TRUST_TIER_COMMUNITY && !g.allows("plugin:invoke:"+rec.GetPluginId()) {
			break
		}
		matching := false
		for _, decl := range manifest.GetAgentTools() {
			if decl.GetName() == tool.Tool && decl.GetEntry() == tool.entry {
				matching = true
				break
			}
		}
		if !matching {
			break
		}
		f, err := os.Open(rec.GetArtifactPath())
		if err != nil {
			break
		}
		b, err := io.ReadAll(io.LimitReader(f, (16<<20)+1))
		_ = f.Close()
		sum := sha256.Sum256(b)
		if err != nil || len(b) > 16<<20 || hex.EncodeToString(sum[:]) != strings.ToLower(manifest.GetArtifactSha256()) {
			break
		}
		out, err := wasm.InvokeJSON(r.Context(), b, tool.entry, req.Arguments)
		if err != nil {
			http.Error(w, "sandbox tool failed", 422)
			return
		}
		writeJSON(w, out)
		return
	}
	http.Error(w, "plugin tool unavailable for this token", 404)
}
