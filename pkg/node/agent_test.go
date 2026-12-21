package node

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/w3743/salp/pkg/identity"
	"github.com/w3743/salp/pkg/pluginhost"
	"github.com/w3743/salp/pkg/pluginhost/pb"
	"google.golang.org/protobuf/encoding/protojson"
)

func agentRequest(t *testing.T, s *httptest.Server, method, path, token string, body any, want int) []byte {
	t.Helper()
	var b []byte
	if body != nil {
		b, _ = json.Marshal(body)
	}
	req, e := http.NewRequest(method, s.URL+path, bytes.NewReader(b))
	if e != nil {
		t.Fatal(e)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	res, e := s.Client().Do(req)
	if e != nil {
		t.Fatal(e)
	}
	defer res.Body.Close()
	raw, e := io.ReadAll(res.Body)
	if e != nil {
		t.Fatal(e)
	}
	if res.StatusCode != want {
		t.Fatalf("%s %s: got %d want %d: %s", method, path, res.StatusCode, want, raw)
	}
	return raw
}
func issueTestGrant(t *testing.T, s *httptest.Server, admin, ttl string, scopes ...string) (id, token string) {
	t.Helper()
	raw := agentRequest(t, s, "POST", "/api/tokens", admin, map[string]any{"name": "test-agent", "scopes": scopes, "ttl": ttl}, 200)
	var out struct{ ID, Token string }
	if err := json.Unmarshal(raw, &out); err != nil || out.ID == "" || out.Token == "" {
		t.Fatal("missing token response")
	}
	return out.ID, out.Token
}

func TestAgentScopedRoutes(t *testing.T) {
	d, e := New(Config{DataDir: t.TempDir()})
	if e != nil {
		t.Fatal(e)
	}
	defer d.Close(context.Background())
	s := httptest.NewServer(d.Handler())
	defer s.Close()
	admin := d.auth.admin
	id, read := issueTestGrant(t, s, admin, "10m", "readonly")
	_, netToken := issueTestGrant(t, s, admin, "10m", "network")
	_, casToken := issueTestGrant(t, s, admin, "10m", "cas")
	_, recoverToken := issueTestGrant(t, s, admin, "10m", "recovery")
	agentRequest(t, s, "GET", "/api/status", read, nil, 200)
	agentRequest(t, s, "GET", "/api/capabilities", "garbage", nil, 401)
	ratio := map[string]float64{"max_relay_ratio": .42}
	agentRequest(t, s, "POST", "/api/traffic", read, ratio, 403)
	agentRequest(t, s, "POST", "/api/traffic", "", ratio, 401)
	agentRequest(t, s, "GET", "/api/tokens", read, nil, 403)
	agentRequest(t, s, "GET", "/api/audit", read, nil, 403)
	agentRequest(t, s, "GET", "/", read, nil, 403)
	agentRequest(t, s, "POST", "/api/list/../traffic", netToken, ratio, 400)
	draft := agentRequest(t, s, "GET", "/api/traffic", read, nil, 200)
	agentRequest(t, s, "POST", "/api/traffic?dry_run=true", netToken, ratio, 200)
	if !bytes.Equal(draft, agentRequest(t, s, "GET", "/api/traffic", read, nil, 200)) {
		t.Fatal("dry-run mutated traffic")
	}
	agentRequest(t, s, "POST", "/api/traffic", netToken, ratio, 200)
	agentRequest(t, s, "POST", "/api/fallback/recover?dry_run=true", recoverToken, nil, 200)
	agentRequest(t, s, "POST", "/api/fallback/recover", recoverToken, nil, 428)
	sum := sha256.Sum256([]byte("sample"))
	hash := hex.EncodeToString(sum[:])
	agentRequest(t, s, "PUT", "/api/cas/"+hash, casToken, map[string][]byte{"data_base64": []byte("bad")}, 400)
	agentRequest(t, s, "PUT", "/api/cas/"+hash, casToken, map[string][]byte{"data_base64": []byte("sample")}, 200)
	agentRequest(t, s, "GET", "/api/cas/"+hash, casToken, nil, 200)
	agentRequest(t, s, "GET", "/api/cas/"+hash, read, nil, 403)
	agentRequest(t, s, "GET", "/_cas/"+hash, "", nil, 404)
	audit := agentRequest(t, s, "GET", "/api/audit", admin, nil, 200)
	if !bytes.Contains(audit, []byte(`"status":403`)) || bytes.Contains(audit, []byte(netToken)) || bytes.Contains(audit, []byte(`"max_relay_ratio"`)) {
		t.Fatal("incorrect audit redaction/coverage")
	}
	agentRequest(t, s, "DELETE", "/api/tokens", admin, map[string]string{"id": id}, 200)
	agentRequest(t, s, "GET", "/api/status", read, nil, 401)
	restarted, err := openAgentAuth(d.cfg.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	if restarted.authenticate(read).ID != "" || restarted.authenticate(netToken).ID == "" {
		t.Fatal("persistent grant or revocation failed")
	}
}

func FuzzAgentScope(f *testing.F) {
	for _, s := range []string{"admin", "*", "plugin:invoke:echo", "plugin:invoke:../admin", "readonly", "network"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if scopeValid(s) && (s == "admin" || s == "*" || strings.ContainsAny(s, "/\\\r\n")) {
			t.Fatal("unsafe scope")
		}
	})
}

// Tiny standalone module: salp_alloc returns offset 1024; echo returns its
// unchanged argument buffer. It imports no host capabilities.
func echoWASM() []byte {
	b := []byte{0, 97, 115, 109, 1, 0, 0, 0}
	section := func(id byte, data []byte) { b = append(b, id, byte(len(data))); b = append(b, data...) }
	section(1, []byte{2, 0x60, 1, 0x7f, 1, 0x7f, 0x60, 2, 0x7f, 0x7f, 1, 0x7e})
	section(3, []byte{2, 0, 1})
	section(5, []byte{1, 0, 1})
	section(7, append(append(append([]byte{3, 10}, []byte("salp_alloc")...), 0, 0, 4, 'e', 'c', 'h', 'o', 0, 1, 6), []byte{'m', 'e', 'm', 'o', 'r', 'y', 2, 0}...))
	a := []byte{0, 0x41, 0x80, 0x08, 0x0b}
	run := []byte{0, 0x20, 0, 0xad, 0x42, 0x20, 0x86, 0x20, 1, 0xad, 0x84, 0x0b}
	section(10, append(append([]byte{2, byte(len(a))}, a...), append([]byte{byte(len(run))}, run...)...))
	return b
}

func TestSignedCommunityAgentTool(t *testing.T) {
	root, priv, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	d, e := New(Config{DataDir: t.TempDir(), RootPublicKeys: []string{base64.RawURLEncoding.EncodeToString(root)}})
	if e != nil {
		t.Fatal(e)
	}
	defer d.Close(context.Background())
	identityForPublisher, e := identity.GenerateNodeIdentity()
	if e != nil {
		t.Fatal(e)
	}
	pp, _ := identityForPublisher.PublicKey()
	pkey, _ := identityForPublisher.PrivateKey()
	cert, e := identity.IssueAdmissionCert(identity.AdmissionCert{SubjectPubKey: identityForPublisher.SignPublic, IssuedAt: time.Now().Add(-time.Minute).Unix(), ExpiresAt: time.Now().Add(time.Hour).Unix()}, priv)
	if e != nil {
		t.Fatal(e)
	}
	artifact := echoWASM()
	sum := sha256.Sum256(artifact)
	m := &pb.PluginManifest{PluginId: "echo", Name: "Echo", Version: "0.1.0", RuntimeType: pb.RuntimeType_RUNTIME_WASM_SANDBOX, PublisherPubkey: pp, AdmissionCert: cert, ArtifactSha256: hex.EncodeToString(sum[:]), ArtifactSize: uint64(len(artifact)), ProtocolIds: []string{"/pub/" + pluginhost.PublisherKeyPrefix(pp) + "/echo/0.1.0/echo"}, AgentTools: []*pb.AgentTool{{Name: "echo", Entry: "echo", Description: "Return input", InputSchema: `{"type":"object"}`, RiskLevel: "read"}}}
	if e = pluginhost.SignPluginManifestCommunity(m, pkey); e != nil {
		t.Fatal(e)
	}
	p := t.TempDir()
	raw, e := protojson.Marshal(m)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(filepath.Join(p, "manifest.json"), raw, 0600); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(filepath.Join(p, "plugin.wasm"), artifact, 0600); e != nil {
		t.Fatal(e)
	}
	s := httptest.NewServer(d.Handler())
	defer s.Close()
	agentRequest(t, s, "POST", "/api/plugins/install", d.auth.admin, map[string]string{"path": p}, 200)
	_, read := issueTestGrant(t, s, d.auth.admin, "10m", "readonly", "plugin:invoke")
	_, specific := issueTestGrant(t, s, d.auth.admin, "10m", "plugin:invoke:echo")
	path := "/api/plugins/invoke"
	req := map[string]any{"id": "echo", "tool": "echo", "arguments": map[string]int{"value": 23}}
	if bytes.Contains(agentRequest(t, s, "GET", "/api/capabilities", read, nil, 200), []byte("community.")) {
		t.Fatal("generic scope listed community tool")
	}
	agentRequest(t, s, "POST", path, read, req, 404)
	caps := agentRequest(t, s, "GET", "/api/capabilities", specific, nil, 200)
	if !bytes.Contains(caps, []byte("Community Unverified Sandbox")) || !bytes.Contains(caps, []byte(".echo.echo")) {
		t.Fatalf("missing trust scope: %s", caps)
	}
	if got := agentRequest(t, s, "POST", path, specific, req, 200); !bytes.Contains(got, []byte(`"value":23`)) {
		t.Fatalf("unexpected tool result %s", got)
	}
	m.AgentTools[0].Description = "tampered"
	if _, err := pluginhost.VerifyPluginPackage(m, "", d.trust); err == nil {
		t.Fatal("signed tool metadata was mutable")
	}
}

func TestSignedCommunityAgentToolGoWasip1(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping cross-compile in short mode")
	}
	toolDir, err := filepath.Abs(filepath.Join("..", "..", "examples", "salp-tool-wasm"))
	if err != nil {
		t.Fatal(err)
	}
	wasmOut := filepath.Join(t.TempDir(), "plugin.wasm")
	cmd := exec.Command("go", "build", "-o", wasmOut, ".")
	cmd.Dir = toolDir
	cmd.Env = append(os.Environ(), "GOOS=wasip1", "GOARCH=wasm")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build salp-tool-wasm: %v\n%s", err, out)
	}
	artifact, err := os.ReadFile(wasmOut)
	if err != nil {
		t.Fatal(err)
	}

	root, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	d, err := New(Config{DataDir: t.TempDir(), RootPublicKeys: []string{base64.RawURLEncoding.EncodeToString(root)}})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close(context.Background())

	pubID, err := identity.GenerateNodeIdentity()
	if err != nil {
		t.Fatal(err)
	}
	pp, _ := pubID.PublicKey()
	pkey, _ := pubID.PrivateKey()
	cert, err := identity.IssueAdmissionCert(identity.AdmissionCert{
		SubjectPubKey: pubID.SignPublic,
		IssuedAt:      time.Now().Add(-time.Minute).Unix(),
		ExpiresAt:     time.Now().Add(time.Hour).Unix(),
	}, priv)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(artifact)
	m := &pb.PluginManifest{
		PluginId:        "gotool",
		Name:            "GoTool",
		Version:         "0.1.0",
		RuntimeType:     pb.RuntimeType_RUNTIME_WASM_SANDBOX,
		PublisherPubkey: pp,
		AdmissionCert:   cert,
		ArtifactSha256:  hex.EncodeToString(sum[:]),
		ArtifactSize:    uint64(len(artifact)),
		ProtocolIds:     []string{"/pub/" + pluginhost.PublisherKeyPrefix(pp) + "/gotool/0.1.0/echo"},
		AgentTools: []*pb.AgentTool{{
			Name:        "echo",
			Entry:       "echo",
			Description: "Echo input JSON from real Go wasip1 module",
			InputSchema: `{"type":"object"}`,
			RiskLevel:   "read",
		}},
	}
	if err := pluginhost.SignPluginManifestCommunity(m, pkey); err != nil {
		t.Fatal(err)
	}
	pkgDir := t.TempDir()
	raw, err := protojson.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pkgDir, "manifest.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pkgDir, "plugin.wasm"), artifact, 0o600); err != nil {
		t.Fatal(err)
	}

	s := httptest.NewServer(d.Handler())
	defer s.Close()
	agentRequest(t, s, "POST", "/api/plugins/install", d.auth.admin, map[string]string{"path": pkgDir}, 200)
	_, specific := issueTestGrant(t, s, d.auth.admin, "10m", "readonly", "plugin:invoke:gotool")
	for _, want := range []string{`{"value":42}`, `{"msg":"second"}`} {
		var args map[string]any
		_ = json.Unmarshal([]byte(want), &args)
		got := agentRequest(t, s, "POST", "/api/plugins/invoke", specific, map[string]any{
			"id":        "gotool",
			"tool":      "echo",
			"arguments": args,
		}, 200)
		if !bytes.Contains(got, []byte(want)) {
			t.Fatalf("got %s want substring %s", got, want)
		}
	}
}
