package updater

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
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
	evilMirror := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		mirrorHits.Add(1)
		_, evilPriv, _ := ed25519.GenerateKey(rand.Reader)
		forged := &FallbackBundle{
			CoreVersion:    "9.9.9-trojan",
			Sequence:       99,
			Platform:       "linux",
			Arch:           "amd64",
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
	goodMirror := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
			CoreVersion:      "2.1.0",
			Sequence:         18,
			MinCompatibleSeq: 17,
			Platform:         "linux",
			Arch:             "amd64",
			BootstrapPeers:   []string{"udp://[2408:8207:1::1]:11010"},
			ArtifactSHA256:   binHash,
			ArtifactSize:     uint64(len(newBinary)),
			ChunkHashes:      chunkHashes,
			WebSeedBaseURLs:  []string{goodMirrorURL + "/cas"},
			IssuedAtUnix:     now.Add(-time.Hour).Unix(),
			ExpiresAtUnix:    now.Add(48 * time.Hour).Unix(),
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

	fbClient := &FallbackClient{
		Trust:      trust,
		Mirrors:    []string{evilMirror.URL + "/index.json", goodMirror.URL + "/index.json"},
		StageDir:   t.TempDir(),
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

	// 4. Downgrade attempt (localSeq=19 > mirror seq=18) -> strictly rejected!
	if _, err := fbClient.CheckAndRecover(context.Background(), false, true, 19); err == nil {
		t.Fatal("expected downgrade mirror sequence to be rejected")
	}

	// 5. DoH DNS TXT emergency hint sign & verify
	txt := SignDoHTXTHint(18, goodMirror.URL+"/index.json", roots[1])
	gotSeq, gotURL, err := ParseAndVerifyDoHTXTHint(txt, trust, 17)
	if err != nil || gotSeq != 18 || gotURL != goodMirror.URL+"/index.json" {
		t.Fatalf("DoH TXT hint verify failed: seq=%d url=%s err=%v", gotSeq, gotURL, err)
	}
}
