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
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/w3743/salp/pkg/updater"
)

// tempDirNoFlake returns a t.TempDir() whose cleanup retries removal until
// transient concurrent writers (the startup-updater staging goroutine can
// outlive RunListener and re-create entries inside the data dir) release
// their handles. Observed on verify-windows CI as:
// "TempDir RemoveAll cleanup: unlinkat ...\update-stage: The directory is not empty."
func tempDirNoFlake(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	t.Cleanup(func() {
		deadline := time.Now().Add(5 * time.Second)
		for {
			err := os.RemoveAll(dir)
			if err == nil {
				return
			}
			if time.Now().After(deadline) {
				t.Errorf("data dir cleanup: %v", err)
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
	})
	return dir
}
func TestRunListenerStagesUpdateWithoutBlockingAPI(t *testing.T) {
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
	cfg := Config{Mode: "desktop", Role: "leaf", DataDir: tempDirNoFlake(t), RunningVersion: "v2.2.1",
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
	res, err := client.Get("http://" + ln.Addr().String() + "/api/status")
	if err != nil {
		t.Fatalf("API must serve while mirror is blocked: %v", err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("API HTTP status = %d", res.StatusCode)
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

func TestUpdateCheckApplyAndRollbackAPI(t *testing.T) {
	target := runtime.GOOS + "/" + runtime.GOARCH
	if !updater.FallbackTargetSupported(target) {
		t.Skip("outside release matrix")
	}
	oldExeData := []byte("salp-old-binary")
	newExeData := []byte("salp-new-binary-v0.0.3")
	exePath := filepath.Join(tempDirNoFlake(t), "salp.exe")
	if err := os.WriteFile(exePath, oldExeData, 0o755); err != nil {
		t.Fatal(err)
	}

	digest := sha256.Sum256(newExeData)
	hash := hex.EncodeToString(digest[:])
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
	mux := http.NewServeMux()
	mirror := httptest.NewTLSServer(mux)
	defer mirror.Close()

	b := &updater.FallbackBundle{
		Schema:        updater.FallbackSchemaV2,
		CoreVersion:   "v0.0.3",
		Sequence:      10,
		IssuedAtUnix:  time.Now().Unix(),
		ExpiresAtUnix: time.Now().Add(time.Hour).Unix(),
		Artifacts: map[string]updater.FallbackArtifact{
			target: {SHA256: hash, Size: uint64(len(newExeData)), ArtifactURLs: []string{mirror.URL + "/bin"}},
		},
	}
	if err := updater.SignFallbackBundle(b, keys[:2]...); err != nil {
		t.Fatal(err)
	}
	mux.HandleFunc("/index", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(b)
	})
	mux.HandleFunc("/bin", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(newExeData)
	})

	d, err := New(Config{
		Mode:                 "desktop",
		Role:                 "leaf",
		DataDir:              tempDirNoFlake(t),
		RunningVersion:       "v0.0.2-alpha.1",
		UpdateRootPublicKeys: roots,
		FallbackMirrors:      []string{mirror.URL + "/index"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close(context.Background())
	d.executablePath = func() (string, error) { return exePath, nil }
	d.startupUpdater.HTTPClient = mirror.Client()

	doReq := func(method, path, csrf string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "http://127.0.0.1"+path, nil)
		r.RemoteAddr = "127.0.0.1:44444"
		if csrf != "" {
			r.Header.Set("X-Salp-CSRF", csrf)
		}
		w := httptest.NewRecorder()
		d.Handler().ServeHTTP(w, r)
		return w
	}

	// CSRF protection must reject unauthenticated apply/rollback.
	if w := doReq(http.MethodPost, "/api/update/apply", ""); w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without CSRF on /api/update/apply, got %d", w.Code)
	}
	if w := doReq(http.MethodPost, "/api/update/rollback", ""); w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without CSRF on /api/update/rollback, got %d", w.Code)
	}

	// GET /api/status includes version & update status.
	statusW := doReq(http.MethodGet, "/api/status", "")
	if statusW.Code != http.StatusOK {
		t.Fatalf("/api/status returned %d", statusW.Code)
	}
	var stDoc struct {
		Version string       `json:"version"`
		Update  UpdateStatus `json:"update"`
	}
	if err := json.Unmarshal(statusW.Body.Bytes(), &stDoc); err != nil {
		t.Fatal(err)
	}
	if stDoc.Version != "v0.0.2-alpha.1" || !stDoc.Update.Enabled {
		t.Fatalf("unexpected /api/status update fields: %+v", stDoc)
	}

	// POST /api/update/check stages v0.0.3.
	chkW := doReq(http.MethodPost, "/api/update/check", d.csrf)
	if chkW.Code != http.StatusOK {
		t.Fatalf("/api/update/check returned %d: %s", chkW.Code, chkW.Body.String())
	}
	var chkSt UpdateStatus
	if err := json.Unmarshal(chkW.Body.Bytes(), &chkSt); err != nil {
		t.Fatal(err)
	}
	if chkSt.StagedVersion != "v0.0.3" || chkSt.StagedSequence != 10 {
		t.Fatalf("unexpected staged status: %+v", chkSt)
	}
	if chkSt.MirrorUsed == "" {
		t.Fatalf("staged status lost mirror_used: %+v", chkSt)
	}

	// POST /api/update/apply swaps binary & marks NeedsRestart.
	appW := doReq(http.MethodPost, "/api/update/apply", d.csrf)
	if appW.Code != http.StatusOK {
		t.Fatalf("/api/update/apply returned %d: %s", appW.Code, appW.Body.String())
	}
	var appSt UpdateStatus
	if err := json.Unmarshal(appW.Body.Bytes(), &appSt); err != nil {
		t.Fatal(err)
	}
	if !appSt.NeedsRestart || appSt.AppliedVersion != "v0.0.3" || appSt.BackupPath == "" || appSt.StagedVersion != "" {
		t.Fatalf("unexpected applied status: %+v", appSt)
	}
	if appSt.MirrorUsed != "" {
		t.Fatalf("mirror_used survived apply: %+v", appSt)
	}
	if got, _ := os.ReadFile(exePath); string(got) != string(newExeData) {
		t.Fatalf("expected updated exe bytes, got %q", got)
	}

	// GET /api/update reflects applied state.
	getW := doReq(http.MethodGet, "/api/update", "")
	if getW.Code != http.StatusOK {
		t.Fatalf("GET /api/update returned %d", getW.Code)
	}

	// POST /api/update/rollback restores old binary.
	rbW := doReq(http.MethodPost, "/api/update/rollback", d.csrf)
	if rbW.Code != http.StatusOK {
		t.Fatalf("/api/update/rollback returned %d: %s", rbW.Code, rbW.Body.String())
	}
	var rbSt UpdateStatus
	if err := json.Unmarshal(rbW.Body.Bytes(), &rbSt); err != nil {
		t.Fatal(err)
	}
	if !rbSt.NeedsRestart || rbSt.AppliedVersion != "" || rbSt.BackupPath != "" {
		t.Fatalf("unexpected rollback status: %+v", rbSt)
	}
	if rbSt.MirrorUsed != "" {
		t.Fatalf("mirror_used survived rollback: %+v", rbSt)
	}
	if got, _ := os.ReadFile(exePath); string(got) != string(oldExeData) {
		t.Fatalf("expected rolled-back exe bytes, got %q", got)
	}
}

func TestRunListenerAutoAppliesUpdateOnExit(t *testing.T) {
	target := runtime.GOOS + "/" + runtime.GOARCH
	if !updater.FallbackTargetSupported(target) {
		t.Skip("outside release matrix")
	}
	oldExeData := []byte("salp-v0.0.4")
	newExeData := []byte("salp-v0.0.5-new-binary")
	exePath := filepath.Join(tempDirNoFlake(t), "salp.exe")
	if err := os.WriteFile(exePath, oldExeData, 0o755); err != nil {
		t.Fatal(err)
	}

	digest := sha256.Sum256(newExeData)
	hash := hex.EncodeToString(digest[:])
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
	mux := http.NewServeMux()
	mirror := httptest.NewTLSServer(mux)
	defer mirror.Close()

	b := &updater.FallbackBundle{
		Schema:        updater.FallbackSchemaV2,
		CoreVersion:   "v0.0.5",
		Sequence:      12,
		IssuedAtUnix:  time.Now().Unix(),
		ExpiresAtUnix: time.Now().Add(time.Hour).Unix(),
		Artifacts: map[string]updater.FallbackArtifact{
			target: {SHA256: hash, Size: uint64(len(newExeData)), ArtifactURLs: []string{mirror.URL + "/bin"}},
		},
	}
	if err := updater.SignFallbackBundle(b, keys[:2]...); err != nil {
		t.Fatal(err)
	}
	mux.HandleFunc("/index", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(b)
	})
	mux.HandleFunc("/bin", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(newExeData)
	})

	d, err := New(Config{
		Mode:                 "desktop",
		Role:                 "leaf",
		DataDir:              tempDirNoFlake(t),
		RunningVersion:       "v0.0.4",
		UpdateRootPublicKeys: roots,
		FallbackMirrors:      []string{mirror.URL + "/index"},
		AutoApplyUpdate:      true,
	})
	if err != nil {
		t.Fatal(err)
	}
	d.executablePath = func() (string, error) { return exePath, nil }
	d.startupUpdater.HTTPClient = mirror.Client()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		_ = d.Close(context.Background())
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- d.RunListener(ctx, ln, nil) }()

	client := http.Client{Timeout: 2 * time.Second}
	var staged UpdateStatus
	for stop := time.Now().Add(5 * time.Second); time.Now().Before(stop); time.Sleep(25 * time.Millisecond) {
		res, err := client.Get("http://" + ln.Addr().String() + "/api/update")
		if err != nil {
			continue
		}
		var cur UpdateStatus
		_ = json.NewDecoder(res.Body).Decode(&cur)
		_ = res.Body.Close()
		staged = cur
		if staged.StagedVersion == "v0.0.5" && staged.StagedPath != "" {
			break
		}
	}
	if staged.StagedVersion != "v0.0.5" || staged.NeedsRestart || staged.AppliedVersion != "" {
		cancel()
		<-done
		t.Fatalf("expected v0.0.5 staged without mid-session apply, got %+v", staged)
	}
	if got, err := os.ReadFile(exePath); err != nil || string(got) != string(oldExeData) {
		cancel()
		<-done
		t.Fatalf("expected running exe untouched while active, err=%v got=%q", err, got)
	}

	cancel()
	if err := <-done; err != nil {
		t.Fatalf("listener: %v", err)
	}

	applied := d.updateStatusSnapshot()
	if applied.AppliedVersion != "v0.0.5" || !applied.NeedsRestart || applied.StagedVersion != "" {
		t.Fatalf("expected auto-apply on exit for v0.0.5, got %+v", applied)
	}
	if got, err := os.ReadFile(exePath); err != nil || string(got) != string(newExeData) {
		t.Fatalf("expected updated exe bytes on disk after exit, err=%v got=%q", err, got)
	}
	if got, err := os.ReadFile(exePath + ".old"); err != nil || string(got) != string(oldExeData) {
		t.Fatalf("expected backup exe bytes at %s.old, err=%v got=%q", exePath, err, got)
	}
}

func TestRunListenerSkipsAutoApplyOnExitWhenDisabled(t *testing.T) {
	target := runtime.GOOS + "/" + runtime.GOARCH
	if !updater.FallbackTargetSupported(target) {
		t.Skip("outside release matrix")
	}
	oldExeData := []byte("salp-v0.0.4")
	newExeData := []byte("salp-v0.0.5-new-binary")
	exePath := filepath.Join(tempDirNoFlake(t), "salp.exe")
	if err := os.WriteFile(exePath, oldExeData, 0o755); err != nil {
		t.Fatal(err)
	}

	digest := sha256.Sum256(newExeData)
	hash := hex.EncodeToString(digest[:])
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
	mux := http.NewServeMux()
	mirror := httptest.NewTLSServer(mux)
	defer mirror.Close()

	b := &updater.FallbackBundle{
		Schema:        updater.FallbackSchemaV2,
		CoreVersion:   "v0.0.5",
		Sequence:      12,
		IssuedAtUnix:  time.Now().Unix(),
		ExpiresAtUnix: time.Now().Add(time.Hour).Unix(),
		Artifacts: map[string]updater.FallbackArtifact{
			target: {SHA256: hash, Size: uint64(len(newExeData)), ArtifactURLs: []string{mirror.URL + "/bin"}},
		},
	}
	if err := updater.SignFallbackBundle(b, keys[:2]...); err != nil {
		t.Fatal(err)
	}
	mux.HandleFunc("/index", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(b)
	})
	mux.HandleFunc("/bin", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(newExeData)
	})

	d, err := New(Config{
		Mode:                   "desktop",
		Role:                   "leaf",
		DataDir:                tempDirNoFlake(t),
		RunningVersion:         "v0.0.4",
		UpdateRootPublicKeys:   roots,
		FallbackMirrors:        []string{mirror.URL + "/index"},
		AutoApplyUpdate:        true,
		DisableAutoApplyUpdate: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	d.executablePath = func() (string, error) { return exePath, nil }
	d.startupUpdater.HTTPClient = mirror.Client()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		_ = d.Close(context.Background())
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- d.RunListener(ctx, ln, nil) }()

	client := http.Client{Timeout: 2 * time.Second}
	var staged UpdateStatus
	for stop := time.Now().Add(5 * time.Second); time.Now().Before(stop); time.Sleep(25 * time.Millisecond) {
		res, err := client.Get("http://" + ln.Addr().String() + "/api/update")
		if err != nil {
			continue
		}
		var cur UpdateStatus
		_ = json.NewDecoder(res.Body).Decode(&cur)
		_ = res.Body.Close()
		staged = cur
		if staged.StagedVersion == "v0.0.5" && staged.StagedPath != "" {
			break
		}
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("listener: %v", err)
	}
	if staged.StagedVersion != "v0.0.5" {
		t.Fatalf("expected v0.0.5 staged, got %+v", staged)
	}
	if got, err := os.ReadFile(exePath); err != nil || string(got) != string(oldExeData) {
		t.Fatalf("expected exe untouched when auto-apply disabled, err=%v got=%q", err, got)
	}
}

func TestRunListenerCleansUpOldBackupOnNewLaunch(t *testing.T) {
	dir := tempDirNoFlake(t)
	exePath := filepath.Join(dir, "salp.exe")
	oldPath := exePath + ".old"
	if err := os.WriteFile(exePath, []byte("new-version"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(oldPath, []byte("old-version"), 0o755); err != nil {
		t.Fatal(err)
	}
	d, err := New(Config{
		Mode:                 "desktop",
		Role:                 "leaf",
		DataDir:              tempDirNoFlake(t),
		RunningVersion:       "v0.0.6",
		DisableStartupUpdate: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	d.executablePath = func() (string, error) { return exePath, nil }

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

	client := http.Client{Timeout: 2 * time.Second}
	res, err := client.Get("http://" + ln.Addr().String() + "/api/update")
	if err != nil {
		t.Fatal(err)
	}
	var st UpdateStatus
	if err := json.NewDecoder(res.Body).Decode(&st); err != nil {
		_ = res.Body.Close()
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if st.BackupPath != "" {
		t.Fatalf("expected backup_path cleared on clean launch, got %q", st.BackupPath)
	}
	if _, err := os.Stat(oldPath); !os.IsNotExist(err) {
		t.Fatalf("expected %s deleted on clean launch, err=%v", oldPath, err)
	}
	if got, err := os.ReadFile(exePath); err != nil || string(got) != "new-version" {
		t.Fatalf("expected current exe untouched, err=%v got=%q", err, got)
	}
}

// syncLogBuffer captures log output that background goroutines write through
// the standard logger while the test goroutine reads it.
type syncLogBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncLogBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncLogBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// Pins issue #205 F2: a check that burns its budget leaves a trace —
// last_error records the timeout with ChunkStore resume progress and the
// startup path logs one line — while plain cancellation stays quiet.
func TestUpdateCheckTimeoutRecordsLastErrorAndLogs(t *testing.T) {
	target := runtime.GOOS + "/" + runtime.GOARCH
	if !updater.FallbackTargetSupported(target) {
		t.Skip("outside release matrix")
	}
	var roots []string
	for range 3 {
		pub, _, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		roots = append(roots, base64.RawURLEncoding.EncodeToString(pub))
	}
	mux := http.NewServeMux()
	mirror := httptest.NewTLSServer(mux)
	defer mirror.Close()
	// The manifest handler blocks until the request context is done, so the
	// check can only end through its deadline.
	mux.HandleFunc("/index", func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	})
	d, err := New(Config{Mode: "desktop", Role: "leaf", DataDir: tempDirNoFlake(t),
		RunningVersion: "v0.0.2", UpdateRootPublicKeys: roots,
		FallbackMirrors: []string{mirror.URL + "/index"}})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close(context.Background())
	d.startupUpdater.HTTPClient = mirror.Client()
	// Pre-populate resume progress so the timeout message must include it.
	if _, err := d.startupUpdater.ChunkStore.Put([]byte("cached-chunk-1")); err != nil {
		t.Fatal(err)
	}
	if _, err := d.startupUpdater.ChunkStore.Put([]byte("cached-chunk-2")); err != nil {
		t.Fatal(err)
	}

	captured := &syncLogBuffer{}
	origOut := log.Writer()
	log.SetOutput(captured)
	t.Cleanup(func() { log.SetOutput(origOut) })

	// Timeout: last_error records the trace with cached-chunk progress.
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	st, err := d.checkAndStageUpdate(ctx)
	if err == nil {
		t.Fatal("expected the blocked check to end in error")
	}
	if !strings.Contains(st.LastError, "timed out") || !strings.Contains(st.LastError, "2 chunks cached") {
		t.Fatalf("timeout left no usable trace: err=%v last_error=%q", err, st.LastError)
	}

	// Cancellation (shutdown) stays quiet: no last_error for a plain cancel.
	d.updateMu.Lock()
	d.updateStatus.LastError = ""
	d.updateMu.Unlock()
	cancCtx, cancCancel := context.WithCancel(context.Background())
	cancCancel()
	st, err = d.checkAndStageUpdate(cancCtx)
	if err == nil {
		t.Fatal("expected the cancelled check to end in error")
	}
	if st.LastError != "" {
		t.Fatalf("cancellation should stay quiet, last_error=%q", st.LastError)
	}

	// The startup path logs the timeout trace like the status face records it.
	d.updateMu.Lock()
	d.updateStatus.LastError = ""
	d.updateMu.Unlock()
	startCtx, startCancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer startCancel()
	d.startUpdateCheck(startCtx)
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if logged := captured.String(); strings.Contains(logged, "startup update check timed out") && strings.Contains(logged, "2 chunks cached") {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("startup check never logged the timeout trace: %q", captured.String())
}
