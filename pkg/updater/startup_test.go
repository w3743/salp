package updater

import (
	"bytes"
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
	"sync/atomic"
	"testing"
	"time"

	"github.com/w3743/salp/pkg/identity"
)

func TestStartupStageSignedMirrorSelection(t *testing.T) {
	target := runtime.GOOS + "/" + runtime.GOARCH
	if !FallbackTargetSupported(target) {
		t.Skip("outside release matrix")
	}
	trust := identity.NewTrustStore()
	var keys []ed25519.PrivateKey
	for range 3 {
		pub, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		if err := trust.AddRoot(pub); err != nil {
			t.Fatal(err)
		}
		keys = append(keys, key)
	}

	data := []byte("release binary")
	sum := sha256.Sum256(data)
	digest := hex.EncodeToString(sum[:])
	var whole, chunks, stale, probes atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/bad-bin", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("wrong bytes")) })
	mux.HandleFunc("/whole", func(w http.ResponseWriter, r *http.Request) { whole.Add(1); _, _ = w.Write(data) })
	mux.HandleFunc("/chunks/", func(w http.ResponseWriter, r *http.Request) { chunks.Add(1); http.NotFound(w, r) })
	mux.HandleFunc("/stale-bin", func(w http.ResponseWriter, r *http.Request) { stale.Add(1); _, _ = w.Write(data) })
	mux.HandleFunc("/unavailable", func(w http.ResponseWriter, r *http.Request) { probes.Add(1); http.NotFound(w, r) })
	server := httptest.NewTLSServer(mux)
	defer server.Close()
	now := time.Now()
	makeManifest := func(path, version string, seq uint64, artifact FallbackArtifact, signers ...ed25519.PrivateKey) {
		t.Helper()
		b := &FallbackBundle{Schema: FallbackSchemaV2, CoreVersion: version, Sequence: seq,
			IssuedAtUnix: now.Unix(), ExpiresAtUnix: now.Add(time.Hour).Unix(),
			Artifacts: map[string]FallbackArtifact{target: artifact}}
		if err := SignFallbackBundle(b, signers...); err != nil {
			t.Fatal(err)
		}
		body, err := json.Marshal(b)
		if err != nil {
			t.Fatal(err)
		}
		mux.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(body) })
	}
	artifact := func(paths ...string) FallbackArtifact {
		a := FallbackArtifact{SHA256: digest, Size: uint64(len(data))}
		for _, p := range paths {
			a.ArtifactURLs = append(a.ArtifactURLs, server.URL+p)
		}
		return a
	}
	a := artifact("/bad-bin", "/whole")
	a.ChunkHashes, a.WebSeeds = []string{digest}, []string{server.URL + "/chunks"}
	makeManifest("/stale", "2.2.2", 4, artifact("/stale-bin"), keys[:2]...)
	makeManifest("/valid", "2.3.0", 5, a, keys[:2]...)
	makeManifest("/conflict", "2.3.1", 5, a, keys[:2]...)
	makeManifest("/preview", "2.4.0-alpha.1", 6, a, keys[:2]...)
	makeManifest("/rollback", "2.1.0", 7, a, keys[:2]...)
	makeManifest("/untrusted", "3.0.0", 8, a, keys[0])

	client := &FallbackClient{Trust: trust, HTTPClient: server.Client(), StageDir: t.TempDir()}
	for _, p := range []string{"/unavailable", "/stale", "/valid", "/preview", "/rollback", "/untrusted"} {
		client.Mirrors = append(client.Mirrors, server.URL+p)
	}

	ctx := context.Background()
	res, err := client.StartupStage(ctx, "dev", 0)
	if err != nil || res != nil || probes.Load() != 0 {
		t.Fatalf("development build contacted mirrors: %v %v", res, err)
	}
	res, err = client.StartupStage(ctx, "v2.2.1", 5)
	if err != nil || res != nil {
		t.Fatalf("equal/lower sequence or unsuitable version accepted: %v %v", res, err)
	}
	res, err = client.StartupStage(ctx, "v2.2.1", 0)
	if err != nil || res == nil || res.Action != FallbackActionArtifactStaged || res.Sequence != 5 || res.MirrorUsed != server.URL+"/valid" {
		t.Fatalf("wrong mirror selected: %v %v", res, err)
	}
	got, err := os.ReadFile(res.StagedPath)
	// Expect 2 chunk requests: preferred .gz probe + raw fallback.
	if err != nil || !bytes.Equal(got, data) || stale.Load() != 0 || chunks.Load() != 2 || whole.Load() != 1 {
		t.Fatalf("incorrect download: %q %v stale=%d chunks=%d whole=%d", got, err, stale.Load(), chunks.Load(), whole.Load())
	}
	if _, err := client.StartupStage(ctx, "v2.2.1", 0); err != nil || whole.Load() != 1 {
		t.Fatalf("verified staged artifact was not reused: %v", err)
	}
	client.Mirrors = append(client.Mirrors, server.URL+"/conflict")
	if res, err := client.StartupStage(ctx, "v2.2.1", 0); err == nil || res != nil {
		t.Fatalf("accepted conflicting signed releases: %v %v", res, err)
	}
	client.Mirrors = []string{server.URL + "/untrusted"}
	if res, err := client.StartupStage(ctx, "v2.2.1", 0); !errors.Is(err, ErrFallbackUntrusted) || res != nil {
		t.Fatalf("insufficiently signed manifest accepted: %v %v", res, err)
	}
}

func TestUpdateVersionOrdering(t *testing.T) {
	ordered := []string{"2.2.1-alpha.2", "2.2.1-alpha.10", "2.2.1-beta", "v2.2.1", "2.2.10", "2.3.0"}
	for i := 1; i < len(ordered); i++ {
		a, b := parseUpdateVersion(ordered[i-1]), parseUpdateVersion(ordered[i])
		if a == nil || b == nil || a.compare(b) >= 0 {
			t.Fatalf("expected %s < %s", ordered[i-1], ordered[i])
		}
	}
	if parseUpdateVersion("2.2.1-alpha.01") != nil || parseUpdateVersion("02.2.1") != nil {
		t.Fatal("invalid version accepted")
	}
}

// Pins issue #205 F5: "no usable source" (nothing configured, or no probe
// returned a manifest) is distinguishable from "presented but untrusted
// signatures".
func TestStartupStageDistinguishesNoSourcesFromUntrusted(t *testing.T) {
	target := runtime.GOOS + "/" + runtime.GOARCH
	if !FallbackTargetSupported(target) {
		t.Skip("outside release matrix")
	}
	trust := identity.NewTrustStore()
	var keys []ed25519.PrivateKey
	for range 3 {
		pub, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		if err := trust.AddRoot(pub); err != nil {
			t.Fatal(err)
		}
		keys = append(keys, key)
	}
	ctx := context.Background()

	// No mirrors and no peer sources: nothing was configured to probe.
	empty := &FallbackClient{Trust: trust, StageDir: t.TempDir()}
	res, err := empty.StartupStage(ctx, "v2.2.1", 0)
	if res != nil || !errors.Is(err, ErrFallbackNoSources) || errors.Is(err, ErrFallbackUntrusted) {
		t.Fatalf("no configured sources: res=%v err=%v", res, err)
	}

	// A configured source that returns no manifest is also "no usable
	// source", not an untrusted-signature verdict.
	dead := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	}))
	defer dead.Close()
	deadClient := &FallbackClient{Trust: trust, HTTPClient: dead.Client(), StageDir: t.TempDir(),
		Mirrors: []string{dead.URL + "/index"}}
	res, err = deadClient.StartupStage(ctx, "v2.2.1", 0)
	if res != nil || !errors.Is(err, ErrFallbackNoSources) || errors.Is(err, ErrFallbackUntrusted) {
		t.Fatalf("source without manifest: res=%v err=%v", res, err)
	}

	// A presented bundle whose signatures fail the threshold stays
	// ErrFallbackUntrusted and must not read as "no sources".
	data := []byte("release binary")
	sum := sha256.Sum256(data)
	now := time.Now()
	b := &FallbackBundle{Schema: FallbackSchemaV2, CoreVersion: "2.2.2", Sequence: 7,
		IssuedAtUnix: now.Unix(), ExpiresAtUnix: now.Add(time.Hour).Unix(),
		Artifacts: map[string]FallbackArtifact{target: {
			SHA256: hex.EncodeToString(sum[:]), Size: uint64(len(data)), ArtifactURLs: []string{dead.URL + "/bin"},
		}}}
	if err := SignFallbackBundle(b, keys[0]); err != nil {
		t.Fatal(err)
	}
	untrusted := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(b)
	}))
	defer untrusted.Close()
	untrustedClient := &FallbackClient{Trust: trust, HTTPClient: untrusted.Client(), StageDir: t.TempDir(),
		Mirrors: []string{untrusted.URL + "/index"}}
	res, err = untrustedClient.StartupStage(ctx, "v2.2.1", 0)
	if res != nil || !errors.Is(err, ErrFallbackUntrusted) || errors.Is(err, ErrFallbackNoSources) {
		t.Fatalf("untrusted signatures: res=%v err=%v", res, err)
	}
}
