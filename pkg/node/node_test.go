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
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protojson"

	"github.com/w3743/salp/pkg/identity"
	"github.com/w3743/salp/pkg/pluginhost"
	"github.com/w3743/salp/pkg/pluginhost/pb"
	"github.com/w3743/salp/pkg/updater"
)

func TestCommunityPublishChunksAndInstallEndToEnd(t *testing.T) {
	rootPub, rootPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{
		Role: "leaf", DataDir: t.TempDir(),
		RootPublicKeys: []string{base64.RawURLEncoding.EncodeToString(rootPub)},
	}
	d, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(d.routes())
	defer srv.Close()

	ident, err := identity.GenerateNodeIdentity()
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := ident.PublicKey()
	priv, _ := ident.PrivateKey()
	cert, err := identity.IssueAdmissionCert(identity.AdmissionCert{
		SubjectPubKey: ident.SignPublic,
		IssuedAt:      time.Now().Add(-time.Minute).Unix(),
		ExpiresAt:     time.Now().Add(time.Hour).Unix(),
	}, rootPriv)
	if err != nil {
		t.Fatal(err)
	}
	// Smallest valid empty WebAssembly module.
	artifact := []byte{0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00}
	sum := sha256.Sum256(artifact)
	manifest := &pb.PluginManifest{
		PluginId: "echo", Name: "Echo", Version: "0.1.0",
		RuntimeType:    pb.RuntimeType_RUNTIME_WASM_SANDBOX,
		ProtocolIds:    []string{"/pub/" + pluginhost.PublisherKeyPrefix(pub) + "/echo/0.1.0/echo"},
		ArtifactSha256: hex.EncodeToString(sum[:]), ArtifactSize: uint64(len(artifact)),
		PublisherPubkey: pub, AdmissionCert: cert,
	}
	if err := pluginhost.SignPluginManifestCommunity(manifest, priv); err != nil {
		t.Fatal(err)
	}
	nonce := []byte("nonce-e2e")
	entry := &pb.CommunityIndexEntry{
		Manifest: manifest, ChunkHashes: updater.SplitArtifact(artifact, 1<<20),
		PublishedAtUnix: time.Now().Unix(), AdmissionCert: cert, Nonce: nonce,
	}
	if err := updater.SignCommunityEntry(entry, priv, pub); err != nil {
		t.Fatal(err)
	}
	for _, hash := range entry.ChunkHashes {
		req, _ := http.NewRequest(http.MethodPut, srv.URL+"/api/chunks/"+hash, bytes.NewReader(artifact))
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("chunk upload failed: %d %s", resp.StatusCode, body)
		}
	}
	entryRaw, err := protojson.Marshal(entry)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.Post(srv.URL+"/api/community-index/merge", "application/json", bytes.NewReader(entryRaw))
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("index merge failed: %d %s", resp.StatusCode, body)
	}
	installBody, _ := json.Marshal(map[string]any{
		"plugin_id": "echo", "version": "0.1.0", "capabilities": []any{},
	})
	resp, err = http.Post(srv.URL+"/api/community/install", "application/json", bytes.NewReader(installBody))
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("community install failed: %d %s", resp.StatusCode, body)
	}
	if _, ok := d.manager.Get("echo"); !ok {
		t.Fatal("plugin not present after install")
	}
	// Applying a root-signed official index revoking the artifact hash must
	// immediately purge the installed plugin.
	official := &pb.OfficialIndexEntry{
		CoreVersion: "2.0.0", CoreSequence: 1, Sequence: 1,
		TimestampUnix:       time.Now().Unix(),
		RevokedPluginHashes: []string{hex.EncodeToString(sum[:])},
	}
	if err := updater.SignOfficialIndex(official, rootPriv); err != nil {
		t.Fatal(err)
	}
	officialRaw, err := protojson.Marshal(official)
	if err != nil {
		t.Fatal(err)
	}
	resp, err = http.Post(srv.URL+"/api/official-index/apply", "application/json", bytes.NewReader(officialRaw))
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("official index apply failed: %d %s", resp.StatusCode, body)
	}
	if _, ok := d.manager.Get("echo"); ok {
		t.Fatal("revoked plugin still installed after official index apply")
	}
}

func TestOfficialPluginABSlotFlow(t *testing.T) {
	rootPub, rootPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{
		Role: "leaf", DataDir: t.TempDir(),
		RootPublicKeys: []string{base64.RawURLEncoding.EncodeToString(rootPub)},
	}
	d, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(d.routes())
	defer srv.Close()
	artifact := []byte{0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00}
	sum := sha256.Sum256(artifact)
	stage := func(version string) {
		t.Helper()
		manifest := &pb.PluginManifest{
			PluginId: "officialdemo", Name: "Official Demo", Version: version,
			RuntimeType:    pb.RuntimeType_RUNTIME_WASM_SANDBOX,
			ProtocolIds:    []string{"/salp/official/demo/1.0"},
			ArtifactSha256: hex.EncodeToString(sum[:]), ArtifactSize: uint64(len(artifact)),
		}
		if err := pluginhost.AddOfficialSignature(manifest, rootPriv); err != nil {
			t.Fatal(err)
		}
		manifestRaw, err := protojson.Marshal(manifest)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := json.Marshal(map[string]any{
			"plugin_id": "officialdemo", "artifact_base64": base64.StdEncoding.EncodeToString(artifact),
			"manifest": json.RawMessage(manifestRaw),
		})
		resp, err := http.Post(srv.URL+"/api/official-plugin/stage", "application/json", bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("stage %s failed: %d %s", version, resp.StatusCode, raw)
		}
	}
	action := func(path string) {
		t.Helper()
		body, _ := json.Marshal(map[string]any{"plugin_id": "officialdemo"})
		resp, err := http.Post(srv.URL+path, "application/json", bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s failed: %d %s", path, resp.StatusCode, raw)
		}
	}
	stage("1.0.0")
	action("/api/official-plugin/activate")
	rec, ok := d.manager.Get("officialdemo")
	if !ok || rec.GetVersion() != "1.0.0" {
		t.Fatalf("after activate v1: %+v", rec)
	}
	stage("2.0.0")
	action("/api/official-plugin/activate")
	rec, _ = d.manager.Get("officialdemo")
	if rec.GetVersion() != "2.0.0" {
		t.Fatalf("after activate v2: %+v", rec)
	}
	action("/api/official-plugin/rollback")
	rec, _ = d.manager.Get("officialdemo")
	if rec.GetVersion() != "1.0.0" {
		t.Fatalf("after rollback: %+v", rec)
	}
}

func TestDaemonNetGradeTrafficShaperAndFallbackRecoveryAPIs(t *testing.T) {
	rootPub, rootPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	mirror := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		b := &updater.FallbackBundle{
			CoreVersion:      "2.1.0",
			Sequence:         20,
			MinCompatibleSeq: 19,
			Platform:         "linux",
			Arch:             "amd64",
			BootstrapPeers:   []string{"udp://[2408:8207::99]:11010"},
			IssuedAtUnix:     time.Now().Add(-time.Minute).Unix(),
			ExpiresAtUnix:    time.Now().Add(time.Hour).Unix(),
		}
		_ = updater.SignFallbackBundle(b, rootPriv)
		_ = json.NewEncoder(w).Encode(b)
	}))
	defer mirror.Close()

	d, err := New(Config{
		Role:            "auto",
		DataDir:         t.TempDir(),
		CoreSequence:    20,
		RootPublicKeys:  []string{base64.RawURLEncoding.EncodeToString(rootPub)},
		FallbackMirrors: []string{mirror.URL + "/official-fallback.json"},
	})
	if err != nil {
		t.Fatal(err)
	}
	d.fallback.HTTPClient = mirror.Client()
	srv := httptest.NewServer(d.routes())
	defer srv.Close()

	// 1. /api/netgrade
	resp, err := http.Get(srv.URL + "/api/netgrade")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/netgrade failed: err=%v", err)
	}
	_ = resp.Body.Close()

	// 2. /api/traffic (update idle relay ratio)
	resp, err = http.Post(srv.URL+"/api/traffic", "application/json", bytes.NewReader([]byte(`{"max_relay_ratio":0.25}`)))
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/traffic failed: err=%v", err)
	}
	_ = resp.Body.Close()

	// 3. /api/fallback/recover (out-of-band bootstrap recovery from free mirror)
	resp, err = http.Post(srv.URL+"/api/fallback/recover", "application/json", bytes.NewReader([]byte(`{"force":true}`)))
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/fallback/recover failed: err=%v", err)
	}
	var res updater.FallbackResult
	if err := json.NewDecoder(resp.Body).Decode(&res); err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if res.Action != updater.FallbackActionBootstrapRecovered || len(res.BootstrapPeers) != 1 {
		t.Fatalf("unexpected fallback recovery result: %+v", res)
	}
}

// Pins issue #205 F1: /api/status reports the port the process actually
// listens on, not the configured default (cfg.APIPort).
func TestStatusReportsResolvedAPIPort(t *testing.T) {
	d, err := New(Config{Mode: "desktop", Role: "leaf", DataDir: t.TempDir(), RunningVersion: "v0.0.7", APIPort: 8848})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		_ = d.Close(context.Background())
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- d.RunListener(ctx, ln, nil) }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("listener: %v", err)
		}
	}()
	_, portStr, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	wantPort, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatal(err)
	}
	url := "http://" + ln.Addr().String() + "/api/status"
	client := http.Client{Timeout: 2 * time.Second}
	var body []byte
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		res, err := client.Get(url)
		if err != nil {
			continue
		}
		body, _ = io.ReadAll(res.Body)
		_ = res.Body.Close()
		if res.StatusCode == http.StatusOK {
			break
		}
	}
	var st struct {
		APIPort int `json:"api_port"`
	}
	if err := json.Unmarshal(body, &st); err != nil {
		t.Fatalf("decode /api/status: %v (body=%q)", err, body)
	}
	if st.APIPort != wantPort {
		t.Fatalf("api_port = %d, want resolved listener port %d (cfg.APIPort = 8848)", st.APIPort, wantPort)
	}
}
