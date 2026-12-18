package node

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/w3743/salp/pkg/updater"
)

func TestRunListenerStagesUpdateWithoutBlockingConsole(t *testing.T) {
	target := runtime.GOOS + "/" + runtime.GOARCH
	if !updater.FallbackTargetSupported(target) {
		t.Skip("outside release matrix")
	}
	data := []byte("signed update")
	digest := sha256.Sum256(data)
	hash := hex.EncodeToString(digest[:])
	mux := http.NewServeMux()
	mirror := httptest.NewTLSServer(mux)
	defer mirror.Close()
	release := make(chan struct{})
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	defer unblock()
	var roots []string
	var keys []ed25519.PrivateKey
	for range 3 {
		pub, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		roots = append(roots, base64.RawURLEncoding.EncodeToString(pub))
		keys = append(keys, key)
	}
	b := &updater.FallbackBundle{Schema: updater.FallbackSchemaV2, CoreVersion: "2.2.2", Sequence: 7,
		IssuedAtUnix: time.Now().Unix(), ExpiresAtUnix: time.Now().Add(time.Hour).Unix(),
		Artifacts: map[string]updater.FallbackArtifact{target: {
			SHA256: hash, Size: uint64(len(data)), ArtifactURLs: []string{mirror.URL + "/binary"},
		}}}
	if err := updater.SignFallbackBundle(b, keys[:2]...); err != nil {
		t.Fatal(err)
	}
	mux.HandleFunc("/index", func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-release:
			_ = json.NewEncoder(w).Encode(b)
		}
	})
	mux.HandleFunc("/binary", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(data) })
	cfg := Config{Mode: "desktop", Role: "leaf", DataDir: t.TempDir(), RunningVersion: "v2.2.1",
		UpdateRootPublicKeys: roots, FallbackMirrors: []string{mirror.URL + "/index"}}
	d, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	d.startupUpdater.HTTPClient = mirror.Client()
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
	client := http.Client{Timeout: time.Second}
	res, err := client.Get("http://" + ln.Addr().String() + "/")
	if err != nil {
		t.Fatalf("console must serve while mirror is blocked: %v", err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("console HTTP status = %d", res.StatusCode)
	}
	unblock()
	for stop := time.Now().Add(3 * time.Second); time.Now().Before(stop); time.Sleep(20 * time.Millisecond) {
		raw, err := os.ReadFile(filepath.Join(cfg.DataDir, "update-stage", "salp-core-7-"+hash+".bin"))
		if err == nil && string(raw) == string(data) {
			return
		}
	}
	t.Fatal("startup did not stage the verified update")
}
