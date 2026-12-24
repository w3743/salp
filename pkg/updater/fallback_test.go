package updater

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/w3743/salp/pkg/identity"
)

func newThreeRootTrust(t *testing.T) (*identity.TrustStore, []ed25519.PrivateKey) {
	t.Helper()
	ts := identity.NewTrustStore()
	var privs []ed25519.PrivateKey
	for i := 0; i < 3; i++ {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		if err := ts.AddRoot(pub); err != nil {
			t.Fatal(err)
		}
		privs = append(privs, priv)
	}
	return ts, privs
}

func TestFallbackSilentWhenP2PHealthyAndRecoversDespiteCompromisedMirror(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	trust, roots := newThreeRootTrust(t)

	newBinary := []byte("verified-salp-v2.1.0-self-sealed-binary-payload")
	binSum := sha256.Sum256(newBinary)
	binHash := hex.EncodeToString(binSum[:])
	chunkHashes := SplitArtifact(newBinary, 16)

	var mirrorHits atomic.Int32

	// Compromised free mirror serving a tampered/downgraded bundle (only 1 root sig or forged sig)
	evilMirror := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		mirrorHits.Add(1)
		_, evilPriv, _ := ed25519.GenerateKey(rand.Reader)
		forged := &FallbackBundle{
			CoreVersion:    "9.9.9-trojan",
			Sequence:       99,
			Platform:       runtime.GOOS,
			Arch:           runtime.GOARCH,
			ArtifactSHA256: strings.Repeat("a", 64),
			IssuedAtUnix:   now.Add(-time.Hour).Unix(),
			ExpiresAtUnix:  now.Add(24 * time.Hour).Unix(),
		}
		_ = SignFallbackBundle(forged, evilPriv)
		_ = json.NewEncoder(w).Encode(forged)
	}))
	defer evilMirror.Close()

	// Legitimate free public hosting mirror (e.g. Cloudflare Pages + R2 WebSeed) signed by 2-of-3 offline roots
	var goodMirrorURL string
	goodMirror := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mirrorHits.Add(1)
		if strings.HasPrefix(r.URL.Path, "/cas/") {
			wantH := strings.TrimPrefix(r.URL.Path, "/cas/")
			for off := 0; off < len(newBinary); off += 16 {
				end := off + 16
				if end > len(newBinary) {
					end = len(newBinary)
				}
				s := sha256.Sum256(newBinary[off:end])
				if hex.EncodeToString(s[:]) == wantH {
					_, _ = w.Write(newBinary[off:end])
					return
				}
			}
			http.NotFound(w, r)
			return
		}
		legit := &FallbackBundle{
			Schema:           FallbackSchemaV2,
			CoreVersion:      "2.1.0",
			Sequence:         18,
			MinCompatibleSeq: 17,
			BootstrapPeers:   []string{"udp://[2408:8207:1::1]:11010"},
			Artifacts: map[string]FallbackArtifact{
				runtime.GOOS + "/" + runtime.GOARCH: {
					SHA256:      binHash,
					Size:        uint64(len(newBinary)),
					ChunkHashes: chunkHashes,
					WebSeeds:    []string{goodMirrorURL + "/cas"},
				},
			},
			IssuedAtUnix:  now.Add(-time.Hour).Unix(),
			ExpiresAtUnix: now.Add(48 * time.Hour).Unix(),
		}
		// Sign with 2 of 3 offline roots
		if err := SignFallbackBundle(legit, roots[0], roots[2]); err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		_ = json.NewEncoder(w).Encode(legit)
	}))
	defer goodMirror.Close()
	goodMirrorURL = goodMirror.URL

	chunksDir := t.TempDir()
	cs, err := OpenChunkStore(chunksDir, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	// Pre-populate 1 chunk locally to verify WebSeed reuses existing P2P CAS cache!
	_, _ = cs.Put(newBinary[:16])

	stageDir := t.TempDir()
	fbClient := &FallbackClient{
		HTTPClient: goodMirror.Client(),
		Trust:      trust,
		Mirrors:    []string{evilMirror.URL + "/index.json", goodMirror.URL + "/index.json"},
		StageDir:   stageDir,
		ChunkStore: cs,
		NowFn:      func() time.Time { return now },
	}

	// 1. P2P healthy -> strictly ZERO external HTTP requests to free hosting!
	resHealthy, err := fbClient.CheckAndRecover(context.Background(), true, false, 17)
	if err != nil || resHealthy.Action != FallbackActionNone {
		t.Fatalf("expected silent no-op when P2P healthy, got res=%+v err=%v", resHealthy, err)
	}
	if mirrorHits.Load() != 0 {
		t.Fatalf("expected 0 external HTTP mirror requests when P2P is healthy, got %d", mirrorHits.Load())
	}

	// 2. P2P isolated at seq=18 (already on latest binary, just dead bootstrap IPs) -> hot-recovers bootstrap peers!
	resBoot, err := fbClient.CheckAndRecover(context.Background(), false, false, 18)
	if err != nil {
		t.Fatalf("bootstrap hot-recovery failed: %v", err)
	}
	if resBoot.Action != FallbackActionBootstrapRecovered || len(resBoot.BootstrapPeers) != 1 {
		t.Fatalf("expected bootstrap hot-recovery, got %+v", resBoot)
	}

	// 3. P2P isolated at seq=17 -> rejects evil mirror, verifies 2/3 root sig on good mirror, stages seq=18 binary!
	resStage, err := fbClient.CheckAndRecover(context.Background(), false, false, 17)
	if err != nil {
		t.Fatalf("artifact fallback recovery failed: %v", err)
	}
	if resStage.Action != FallbackActionArtifactStaged || resStage.Sequence != 18 {
		t.Fatalf("unexpected stage result: %+v", resStage)
	}
	stagedRaw, err := os.ReadFile(resStage.StagedPath)
	if err != nil || !bytes.Equal(stagedRaw, newBinary) {
		t.Fatalf("staged binary mismatch: err=%v", err)
	}
	// SALP-L33 parity: the recovered node caches the verified manifest for
	// neighbor seeding, exactly like StartupStage.
	if _, _, err := LoadVerifiedManifest(stageDir, trust, now); err != nil {
		t.Fatalf("LoadVerifiedManifest after recovery staging: %v", err)
	}
	// SALP-L33: recovery staging shares the startup naming scheme, so
	// LoadStagedUpdate reads exactly what CheckAndRecover wrote.
	loaded, err := LoadStagedUpdate(stageDir)
	if err != nil {
		t.Fatalf("LoadStagedUpdate after recovery staging: %v", err)
	}
	if loaded.Sequence != resStage.Sequence || loaded.StagedPath != resStage.StagedPath {
		t.Fatalf("loaded metadata = %+v vs %+v", loaded, resStage)
	}
	loadedRaw, err := os.ReadFile(loaded.StagedPath)
	if err != nil || !bytes.Equal(loadedRaw, newBinary) {
		t.Fatalf("loaded staged binary mismatch: err=%v", err)
	}

	// 4. Downgrade attempt (localSeq=19 > mirror seq=18) -> strictly rejected!
	if _, err := fbClient.CheckAndRecover(context.Background(), false, true, 19); err == nil {
		t.Fatal("expected downgrade mirror sequence to be rejected")
	}

	// 5. DoH DNS TXT emergency hint sign & verify
	txt := SignDoHTXTHint(18, goodMirror.URL+"/index.json", roots[1], roots[2])
	if _, _, err := ParseAndVerifyDoHTXTHint(SignDoHTXTHint(18, goodMirror.URL, roots[1], roots[1]), trust, 17); err == nil {
		t.Fatal("duplicate root signature met threshold")
	}
	gotSeq, gotURL, err := ParseAndVerifyDoHTXTHint(txt, trust, 17)
	if err != nil || gotSeq != 18 || gotURL != goodMirror.URL+"/index.json" {
		t.Fatalf("DoH TXT hint verify failed: seq=%d url=%s err=%v", gotSeq, gotURL, err)
	}
}

func TestFallbackV2SelectsAndVerifiesHostArtifact(t *testing.T) {
	target := runtime.GOOS + "/" + runtime.GOARCH
	if !FallbackTargetSupported(target) {
		t.Skip("host is outside the release matrix")
	}
	trust := identity.NewTrustStore()
	var signers []ed25519.PrivateKey
	for i := 0; i < 3; i++ {
		pub, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		if err := trust.AddRoot(pub); err != nil {
			t.Fatal(err)
		}
		if i < 2 {
			signers = append(signers, key)
		}
	}
	local := []byte("local platform binary")
	other := []byte("different platform binary")
	otherTarget := "windows/amd64"
	if target == otherTarget {
		otherTarget = "linux/arm64"
	}
	var legacyHits, otherHits atomic.Int32
	var manifest []byte
	mux := http.NewServeMux()
	mux.HandleFunc("/official-fallback-v2.json", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(manifest) })
	mux.HandleFunc("/official-fallback.json", func(w http.ResponseWriter, r *http.Request) { legacyHits.Add(1); http.NotFound(w, r) })
	mux.HandleFunc("/right", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(local) })
	mux.HandleFunc("/wrong", func(w http.ResponseWriter, r *http.Request) { otherHits.Add(1); _, _ = w.Write(other) })
	server := httptest.NewTLSServer(mux)
	defer server.Close()
	makeArtifact := func(data []byte, path string) FallbackArtifact {
		h := sha256.Sum256(data)
		return FallbackArtifact{SHA256: hex.EncodeToString(h[:]), Size: uint64(len(data)), ArtifactURLs: []string{server.URL + path}}
	}
	now := time.Now()
	b := FallbackBundle{Schema: FallbackSchemaV2, CoreVersion: "2.2.0", Sequence: 5, MinCompatibleSeq: 4, IssuedAtUnix: now.Unix(), ExpiresAtUnix: now.Add(time.Hour).Unix(),
		Artifacts: map[string]FallbackArtifact{target: makeArtifact(local, "/right"), otherTarget: makeArtifact(other, "/wrong")}}
	if err := SignFallbackBundle(&b, signers...); err != nil {
		t.Fatal(err)
	}
	var err error
	if manifest, err = json.Marshal(b); err != nil {
		t.Fatal(err)
	}
	client := FallbackClient{Trust: trust, HTTPClient: server.Client(), StageDir: t.TempDir(), Mirrors: []string{server.URL + "/official-fallback.json", server.URL + "/official-fallback-v2.json"}}
	got, err := client.CheckAndRecover(context.Background(), false, true, 4)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(got.StagedPath)
	if err != nil || !bytes.Equal(data, local) || got.Action != FallbackActionArtifactStaged || legacyHits.Load() != 0 || otherHits.Load() != 0 {
		t.Fatalf("result=%+v, data=%q, error=%v (legacy=%d other=%d)", got, data, err, legacyHits.Load(), otherHits.Load())
	}
	// Even a non-local entry must be covered by the signature.
	b.Artifacts[otherTarget] = makeArtifact(other, "/changed")
	if err := VerifyFallbackBundle(&b, trust, 4, now); !errors.Is(err, ErrFallbackUntrusted) {
		t.Fatalf("tampered entry accepted: %v", err)
	}
}

func TestFetchVerifiedChunkPrefersGzipWithRawFallback(t *testing.T) {
	plain := bytes.Repeat([]byte("salp-compressed-chunk-"), 200)
	sum := sha256.Sum256(plain)
	wantHash := hex.EncodeToString(sum[:])

	var gzBuf bytes.Buffer
	gw := gzip.NewWriter(&gzBuf)
	_, _ = gw.Write(plain)
	_ = gw.Close()
	gzBytes := gzBuf.Bytes()

	var gzHits, rawHits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/prefer/" + wantHash + ".gz":
			gzHits.Add(1)
			_, _ = w.Write(gzBytes)
		case "/prefer/" + wantHash:
			rawHits.Add(1)
			_, _ = w.Write(plain)
		case "/fallback/" + wantHash + ".gz":
			http.NotFound(w, r)
		case "/fallback/" + wantHash:
			rawHits.Add(1)
			_, _ = w.Write(plain)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	got := fetchVerifiedChunk(context.Background(), srv.Client(), srv.URL+"/prefer", wantHash)
	if !bytes.Equal(got, plain) || gzHits.Load() != 1 || rawHits.Load() != 0 {
		t.Fatalf("expected .gz preferred without raw hit: ok=%v gz=%d raw=%d", bytes.Equal(got, plain), gzHits.Load(), rawHits.Load())
	}
	got = fetchVerifiedChunk(context.Background(), srv.Client(), srv.URL+"/fallback", wantHash)
	if !bytes.Equal(got, plain) || rawHits.Load() != 1 {
		t.Fatalf("expected raw fallback after 404 .gz: ok=%v raw=%d", bytes.Equal(got, plain), rawHits.Load())
	}
}
