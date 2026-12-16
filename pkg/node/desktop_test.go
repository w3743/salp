package node

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protojson"

	"github.com/w3743/salp/pkg/identity"
	"github.com/w3743/salp/pkg/pluginhost"
	"github.com/w3743/salp/pkg/pluginhost/pb"
	"github.com/w3743/salp/pkg/sealer"
	"github.com/w3743/salp/pkg/updater"
	"github.com/w3743/salp/plugins/webui"
)

func TestDesktopCommunityMarketInstall(t *testing.T) {
	rootPub, rootPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	seal, err := sealer.NewPlatformSealer(sealer.SealerConfig{Dir: dir + "/sealer"})
	if err != nil {
		t.Fatal(err)
	}
	ident, err := identity.LoadOrInitIdentity(seal, dir+"/identity")
	if err != nil {
		t.Fatal(err)
	}
	trust := identity.NewTrustStore(rootPub)
	manager, err := pluginhost.NewManager(dir+"/plugins", trust)
	if err != nil {
		t.Fatal(err)
	}
	community, err := updater.OpenIndexStore(dir+"/community", updater.NewCommunityGuard(trust, updater.CommunityLimits{}))
	if err != nil {
		t.Fatal(err)
	}
	chunks, err := updater.OpenChunkStore(dir+"/chunks", 4<<20)
	if err != nil {
		t.Fatal(err)
	}
	officialStore, err := updater.OpenOfficialIndexStore(dir+"/official-index", trust)
	if err != nil {
		t.Fatal(err)
	}
	slots, err := updater.OpenPluginSlotStore(dir + "/slots")
	if err != nil {
		t.Fatal(err)
	}
	d := &Node{cfg: Config{Mode: "desktop", DataDir: dir}, shell: webui.NewShell(ident.PeerID), manager: manager, trust: trust, sealer: seal, ident: ident, community: community, official: officialStore, chunks: chunks, slots: slots, csrf: "test-csrf", started: time.Now()}
	srv := httptest.NewServer(d.Handler())
	defer srv.Close()

	pident, err := identity.GenerateNodeIdentity()
	if err != nil {
		t.Fatal(err)
	}
	ppub, _ := pident.PublicKey()
	ppriv, _ := pident.PrivateKey()
	cert, err := identity.IssueAdmissionCert(identity.AdmissionCert{
		SubjectPubKey: pident.SignPublic,
		IssuedAt:      time.Now().Add(-time.Minute).Unix(),
		ExpiresAt:     time.Now().Add(time.Hour).Unix(),
	}, rootPriv)
	if err != nil {
		t.Fatal(err)
	}
	artifact := []byte{0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00}
	sum := sha256.Sum256(artifact)
	manifest := &pb.PluginManifest{
		PluginId: "echo", Name: "Echo", Version: "0.1.0",
		RuntimeType:    pb.RuntimeType_RUNTIME_WASM_SANDBOX,
		ProtocolIds:    []string{"/pub/" + pluginhost.PublisherKeyPrefix(ppub) + "/echo/0.1.0/echo"},
		ArtifactSha256: hex.EncodeToString(sum[:]), ArtifactSize: uint64(len(artifact)),
		PublisherPubkey: ppub, AdmissionCert: cert,
	}
	if err := pluginhost.SignPluginManifestCommunity(manifest, ppriv); err != nil {
		t.Fatal(err)
	}
	entry := &pb.CommunityIndexEntry{
		Manifest: manifest, ChunkHashes: updater.SplitArtifact(artifact, 1<<20),
		PublishedAtUnix: time.Now().Unix(), AdmissionCert: cert, Nonce: []byte("desktop-nonce"),
	}
	if err := updater.SignCommunityEntry(entry, ppriv, ppub); err != nil {
		t.Fatal(err)
	}
	for _, hash := range entry.ChunkHashes {
		req, _ := http.NewRequest(http.MethodPut, srv.URL+"/api/chunks/"+hash, bytes.NewReader(artifact))
		req.Header.Set("X-Salp-CSRF", d.csrf)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("chunk upload status %d", resp.StatusCode)
		}
	}
	raw, _ := protojson.Marshal(entry)
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/api/community-index/merge", bytes.NewReader(raw))
	req.Header.Set("X-Salp-CSRF", d.csrf)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("merge failed %d %s", resp.StatusCode, body)
	}
	form := url.Values{"csrf": {d.csrf}, "plugin_id": {"echo"}, "version": {"0.1.0"}}
	resp, err = http.PostForm(srv.URL+"/api/community/install", form)
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode >= 400 {
		t.Fatalf("install failed %d %s", resp.StatusCode, body)
	}
	if _, ok := manager.Get("echo"); !ok {
		t.Fatal("plugin not installed via market form")
	}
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
	req, _ = http.NewRequest(http.MethodPost, srv.URL+"/api/official-index/apply", bytes.NewReader(officialRaw))
	req.Header.Set("X-Salp-CSRF", d.csrf)
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("official index apply failed %d %s", resp.StatusCode, body)
	}
	if _, ok := manager.Get("echo"); ok {
		t.Fatal("desktop plugin survived official revocation")
	}
	// Official plugin A/B stage + activate must install through the desktop.
	officialArtifact := append(append([]byte{}, artifact...), 0x00, 0x02, 0x00, 0x00)
	officialSum := sha256.Sum256(officialArtifact)
	officialManifest := &pb.PluginManifest{
		PluginId: "officialdemo", Name: "Official Demo", Version: "1.0.0",
		RuntimeType:    pb.RuntimeType_RUNTIME_WASM_SANDBOX,
		ProtocolIds:    []string{"/salp/official/demo/1.0"},
		ArtifactSha256: hex.EncodeToString(officialSum[:]), ArtifactSize: uint64(len(officialArtifact)),
	}
	if err := pluginhost.AddOfficialSignature(officialManifest, rootPriv); err != nil {
		t.Fatal(err)
	}
	manifestRaw, err := protojson.Marshal(officialManifest)
	if err != nil {
		t.Fatal(err)
	}
	stageBody, _ := json.Marshal(map[string]any{
		"plugin_id": "officialdemo", "artifact_base64": base64.StdEncoding.EncodeToString(officialArtifact),
		"manifest": json.RawMessage(manifestRaw),
	})
	req, _ = http.NewRequest(http.MethodPost, srv.URL+"/api/official-plugin/stage", bytes.NewReader(stageBody))
	req.Header.Set("X-Salp-CSRF", d.csrf)
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("official stage failed %d %s", resp.StatusCode, body)
	}
	activateBody, _ := json.Marshal(map[string]any{"plugin_id": "officialdemo"})
	req, _ = http.NewRequest(http.MethodPost, srv.URL+"/api/official-plugin/activate", bytes.NewReader(activateBody))
	req.Header.Set("X-Salp-CSRF", d.csrf)
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("official activate failed %d %s", resp.StatusCode, body)
	}
	if rec, ok := manager.Get("officialdemo"); !ok || rec.GetVersion() != "1.0.0" {
		t.Fatalf("official plugin not installed: %+v", rec)
	}

	// Builtin bundle and /p/ host-controlled shell must serve real routes.
	bundle := buildBuiltinBundle(ident, nil, nil)
	d.shell = bundle.Shell
	for _, p := range bundle.Plugins {
		if err := d.manager.RegisterBuiltin(p); err != nil {
			t.Fatalf("register builtin %s: %v", p.Manifest().GetPluginId(), err)
		}
	}
	resp, err = http.Get(srv.URL + "/p/")
	if err != nil {
		t.Fatal(err)
	}
	pBody, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || len(pBody) == 0 {
		t.Fatalf("/p/ status=%d", resp.StatusCode)
	}
}
