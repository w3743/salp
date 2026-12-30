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
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/w3743/salp/pkg/updater"
)

func newTestUpdateRoots(t *testing.T) ([]string, []ed25519.PrivateKey) {
	t.Helper()
	var roots []string
	var keys []ed25519.PrivateKey
	for range 3 {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		roots = append(roots, base64.RawURLEncoding.EncodeToString(pub))
		keys = append(keys, priv)
	}
	return roots, keys
}

func makeSignedV2Bundle(t *testing.T, target, version string, seq uint64, bin []byte, chunkHashes, webSeeds, artifactURLs []string, issuedAt, expiresAt time.Time, signKeys ...ed25519.PrivateKey) *updater.FallbackBundle {
	t.Helper()
	sum := sha256.Sum256(bin)
	b := &updater.FallbackBundle{
		Schema:        updater.FallbackSchemaV2,
		CoreVersion:   version,
		Sequence:      seq,
		IssuedAtUnix:  issuedAt.Unix(),
		ExpiresAtUnix: expiresAt.Unix(),
		Artifacts: map[string]updater.FallbackArtifact{
			target: {
				SHA256:       hex.EncodeToString(sum[:]),
				Size:         uint64(len(bin)),
				ChunkHashes:  chunkHashes,
				WebSeeds:     webSeeds,
				ArtifactURLs: artifactURLs,
			},
		},
	}
	if err := updater.SignFallbackBundle(b, signKeys...); err != nil {
		t.Fatal(err)
	}
	return b
}

// TestUpdateRejectsBadManifestInputs verifies expired manifests, wrong signing
// roots, downgraded sequences, and corrupted CAS chunks are all rejected
// without staging a partial artifact or modifying the running executable.
func TestUpdateRejectsBadManifestInputs(t *testing.T) {
	target := runtime.GOOS + "/" + runtime.GOARCH
	if !updater.FallbackTargetSupported(target) {
		t.Skip("outside release matrix")
	}
	oldExe := []byte("salp-current-v0.0.11")
	newExe := []byte("salp-candidate-v0.0.12-payload")
	sum := sha256.Sum256(newExe)
	chunkHash := hex.EncodeToString(sum[:])

	roots, keys := newTestUpdateRoots(t)
	_, wrongKeys := newTestUpdateRoots(t)
	now := time.Now().UTC()

	cases := []struct {
		name      string
		bundle    func(url string) *updater.FallbackBundle
		corruptCh bool
		expectErr bool
	}{
		{
			name:      "expired_manifest",
			expectErr: true,
			bundle: func(u string) *updater.FallbackBundle {
				return makeSignedV2Bundle(t, target, "0.0.12", 12, newExe, nil, nil, []string{u + "/bin"}, now.Add(-48*time.Hour), now.Add(-24*time.Hour), keys[:2]...)
			},
		},
		{
			name:      "wrong_root",
			expectErr: true,
			bundle: func(u string) *updater.FallbackBundle {
				return makeSignedV2Bundle(t, target, "0.0.12", 12, newExe, nil, nil, []string{u + "/bin"}, now.Add(-time.Minute), now.Add(time.Hour), wrongKeys[:2]...)
			},
		},
		{
			// Validly signed older manifest is treated as "no newer update" by
			// StartupStage (err == nil) and must never be staged or applied.
			name:      "downgraded_sequence",
			expectErr: false,
			bundle: func(u string) *updater.FallbackBundle {
				return makeSignedV2Bundle(t, target, "0.0.10", 10, newExe, nil, nil, []string{u + "/bin"}, now.Add(-time.Minute), now.Add(time.Hour), keys[:2]...)
			},
		},
		{
			name:      "corrupted_chunk",
			corruptCh: true,
			expectErr: true,
			bundle: func(u string) *updater.FallbackBundle {
				return makeSignedV2Bundle(t, target, "0.0.12", 12, newExe, []string{chunkHash}, []string{u + "/cas"}, nil, now.Add(-time.Minute), now.Add(time.Hour), keys[:2]...)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mux := http.NewServeMux()
			srv := httptest.NewTLSServer(mux)
			defer srv.Close()

			b := tc.bundle(srv.URL)
			mux.HandleFunc("/index", func(w http.ResponseWriter, _ *http.Request) {
				_ = json.NewEncoder(w).Encode(b)
			})
			mux.HandleFunc("/bin", func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write(newExe)
			})
			mux.HandleFunc("/cas/"+chunkHash, func(w http.ResponseWriter, _ *http.Request) {
				if tc.corruptCh {
					_, _ = w.Write([]byte("corrupted-chunk-bytes"))
					return
				}
				_, _ = w.Write(newExe)
			})

			exePath := filepath.Join(tempDirNoFlake(t), "salp.exe")
			if err := os.WriteFile(exePath, oldExe, 0o755); err != nil {
				t.Fatal(err)
			}
			d, err := New(Config{
				Mode:                   "desktop",
				Role:                   "leaf",
				DataDir:                tempDirNoFlake(t),
				RunningVersion:         "v0.0.11",
				CoreSequence:           11,
				UpdateRootPublicKeys:   roots,
				FallbackMirrors:        []string{srv.URL + "/index"},
				DisableAutoApplyUpdate: true,
			})
			if err != nil {
				t.Fatal(err)
			}
			defer d.Close(context.Background())
			d.executablePath = func() (string, error) { return exePath, nil }
			d.startupUpdater.HTTPClient = srv.Client()

			st, err := d.checkAndStageUpdate(context.Background())
			if tc.expectErr {
				if err == nil {
					t.Fatalf("expected %s to fail, got staged status %+v", tc.name, st)
				}
				if st.LastError == "" {
					t.Fatalf("expected populated LastError for %s, got %+v", tc.name, st)
				}
			} else if err != nil {
				t.Fatalf("expected %s to be ignored as non-newer, got err=%v", tc.name, err)
			}
			if st.StagedPath != "" || st.StagedVersion != "" {
				t.Fatalf("expected empty staged state, got %+v", st)
			}
			if got, err := os.ReadFile(exePath); err != nil || !bytes.Equal(got, oldExe) {
				t.Fatalf("running executable must remain unchanged (err=%v)", err)
			}
			if staged, err := updater.LoadStagedUpdate(d.updateStageDir()); err != nil || staged != nil {
				t.Fatalf("expected nothing staged in update-stage, got staged=%+v err=%v", staged, err)
			}
		})
	}
}

// TestUpdateInterruptedDownloadAndRetry verifies that a truncated/interrupted
// download does not leave a usable staged binary, and a subsequent healthy
// check succeeds cleanly.
func TestUpdateInterruptedDownloadAndRetry(t *testing.T) {
	target := runtime.GOOS + "/" + runtime.GOARCH
	if !updater.FallbackTargetSupported(target) {
		t.Skip("outside release matrix")
	}
	oldExe := []byte("salp-old-v0.0.11")
	newExe := []byte("salp-new-v0.0.12-complete-payload")
	roots, keys := newTestUpdateRoots(t)
	now := time.Now().UTC()

	var failDownload atomic.Bool
	failDownload.Store(true)

	mux := http.NewServeMux()
	srv := httptest.NewTLSServer(mux)
	defer srv.Close()

	b := makeSignedV2Bundle(t, target, "0.0.12", 12, newExe, nil, nil, []string{srv.URL + "/bin"}, now.Add(-time.Minute), now.Add(time.Hour), keys[:2]...)
	mux.HandleFunc("/index", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(b)
	})
	mux.HandleFunc("/bin", func(w http.ResponseWriter, _ *http.Request) {
		if failDownload.Load() {
			_, _ = w.Write(newExe[:len(newExe)/2]) // truncated download
			return
		}
		_, _ = w.Write(newExe)
	})

	exePath := filepath.Join(tempDirNoFlake(t), "salp.exe")
	if err := os.WriteFile(exePath, oldExe, 0o755); err != nil {
		t.Fatal(err)
	}
	d, err := New(Config{
		Mode:                   "desktop",
		Role:                   "leaf",
		DataDir:                tempDirNoFlake(t),
		RunningVersion:         "v0.0.11",
		CoreSequence:           11,
		UpdateRootPublicKeys:   roots,
		FallbackMirrors:        []string{srv.URL + "/index"},
		DisableAutoApplyUpdate: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close(context.Background())
	d.executablePath = func() (string, error) { return exePath, nil }
	d.startupUpdater.HTTPClient = srv.Client()

	// Attempt 1: truncated download must fail without staging or touching exe.
	st, err := d.checkAndStageUpdate(context.Background())
	if err == nil {
		t.Fatalf("expected truncated download to fail, got %+v", st)
	}
	if staged, lErr := updater.LoadStagedUpdate(d.updateStageDir()); lErr != nil || staged != nil {
		t.Fatalf("truncated download must not leave staged metadata/binary: staged=%+v err=%v", staged, lErr)
	}
	if got, _ := os.ReadFile(exePath); !bytes.Equal(got, oldExe) {
		t.Fatalf("expected old executable untouched after failed download")
	}

	// Attempt 2: after network recovers, check stages the verified binary.
	failDownload.Store(false)
	st, err = d.checkAndStageUpdate(context.Background())
	if err != nil {
		t.Fatalf("expected retry check to succeed, got err=%v status=%+v", err, st)
	}
	if st.StagedVersion != "0.0.12" || st.StagedSequence != 12 || st.LastError != "" {
		t.Fatalf("unexpected status after retry: %+v", st)
	}
}

// TestUpdateRejectsTamperedStageAndMissingTarget verifies apply fails closed
// when the staged binary is corrupted after download or when the target path
// cannot be replaced.
func TestUpdateRejectsTamperedStageAndMissingTarget(t *testing.T) {
	target := runtime.GOOS + "/" + runtime.GOARCH
	if !updater.FallbackTargetSupported(target) {
		t.Skip("outside release matrix")
	}
	oldExe := []byte("salp-old-v0.0.11")
	newExe := []byte("salp-new-v0.0.12-verified")
	roots, keys := newTestUpdateRoots(t)
	now := time.Now().UTC()

	mux := http.NewServeMux()
	srv := httptest.NewTLSServer(mux)
	defer srv.Close()

	b := makeSignedV2Bundle(t, target, "0.0.12", 12, newExe, nil, nil, []string{srv.URL + "/bin"}, now.Add(-time.Minute), now.Add(time.Hour), keys[:2]...)
	mux.HandleFunc("/index", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(b)
	})
	mux.HandleFunc("/bin", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(newExe)
	})

	exePath := filepath.Join(tempDirNoFlake(t), "salp.exe")
	if err := os.WriteFile(exePath, oldExe, 0o755); err != nil {
		t.Fatal(err)
	}
	d, err := New(Config{
		Mode:                   "desktop",
		Role:                   "leaf",
		DataDir:                tempDirNoFlake(t),
		RunningVersion:         "v0.0.11",
		CoreSequence:           11,
		UpdateRootPublicKeys:   roots,
		FallbackMirrors:        []string{srv.URL + "/index"},
		DisableAutoApplyUpdate: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close(context.Background())
	d.executablePath = func() (string, error) { return exePath, nil }
	d.startupUpdater.HTTPClient = srv.Client()

	st, err := d.checkAndStageUpdate(context.Background())
	if err != nil {
		t.Fatalf("stage failed: %v", err)
	}

	// Tamper with staged binary after staging -> apply must reject and preserve old exe.
	if err := os.WriteFile(st.StagedPath, []byte("tampered-after-stage"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := d.applyStagedUpdate(); err == nil {
		t.Fatalf("expected apply to fail on tampered staged binary")
	}
	if got, _ := os.ReadFile(exePath); !bytes.Equal(got, oldExe) {
		t.Fatalf("expected old executable untouched after tampered stage rejection")
	}

	// Restore valid staged binary, then point executablePath at a directory (unreplaceable target).
	if err := os.WriteFile(st.StagedPath, newExe, 0o600); err != nil {
		t.Fatal(err)
	}
	dirTarget := filepath.Join(tempDirNoFlake(t), "not-a-file")
	if err := os.MkdirAll(dirTarget, 0o755); err != nil {
		t.Fatal(err)
	}
	d.executablePath = func() (string, error) { return dirTarget, nil }
	if _, err := d.applyStagedUpdate(); err == nil {
		t.Fatalf("expected apply to fail when target executable is not a regular file")
	}
}

// TestUpdateRollbackAfterBackupCleanupReportsClearError documents and verifies
// the rollback boundary: once a new version has launched cleanly and removed
// <exe>.old via cleanupPreviousExecutableBackup, POST /api/update/rollback
// returns 409 Conflict with a clear message and leaves the current executable
// intact.
func TestUpdateRollbackAfterBackupCleanupReportsClearError(t *testing.T) {
	dir := tempDirNoFlake(t)
	exePath := filepath.Join(dir, "salp.exe")
	oldPath := exePath + ".old"
	currentExe := []byte("salp-v0.0.12-running")
	if err := os.WriteFile(exePath, currentExe, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(oldPath, []byte("salp-v0.0.11-old"), 0o755); err != nil {
		t.Fatal(err)
	}
	d, err := New(Config{
		Mode:                 "desktop",
		Role:                 "leaf",
		DataDir:              tempDirNoFlake(t),
		RunningVersion:       "v0.0.12",
		CoreSequence:         12,
		DisableStartupUpdate: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close(context.Background())
	d.executablePath = func() (string, error) { return exePath, nil }

	// Simulate clean launch cleanup (as RunListener does).
	d.cleanupPreviousExecutableBackup()
	if _, err := os.Stat(oldPath); !os.IsNotExist(err) {
		t.Fatalf("expected backup removed, err=%v", err)
	}

	r := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/update/rollback", nil)
	r.RemoteAddr = "127.0.0.1:44445"
	r.Header.Set("X-Salp-CSRF", d.csrf)
	w := httptest.NewRecorder()
	d.Handler().ServeHTTP(w, r)
	if w.Code != http.StatusConflict {
		t.Fatalf("expected 409 Conflict when backup is gone, got %d: %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "backup executable not found") {
		t.Fatalf("expected clear missing-backup message, got %q", w.Body.String())
	}
	if got, err := os.ReadFile(exePath); err != nil || !bytes.Equal(got, currentExe) {
		t.Fatalf("current executable must remain intact after failed rollback (err=%v)", err)
	}
}
