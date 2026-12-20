package updater

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/w3743/salp/pkg/identity"
)

func TestStartupStageWritesMetadataAndLoadsVerified(t *testing.T) {
	target := runtime.GOOS + "/" + runtime.GOARCH
	if !FallbackTargetSupported(target) {
		t.Skip("outside release matrix")
	}
	payload := []byte("verified-update-binary-payload")
	sum := sha256.Sum256(payload)
	hash := hex.EncodeToString(sum[:])

	trust := identity.NewTrustStore()
	var keys []ed25519.PrivateKey
	for range 3 {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		_ = trust.AddRoot(pub)
		keys = append(keys, priv)
	}
	b := &FallbackBundle{
		Schema:        FallbackSchemaV2,
		CoreVersion:   "v0.0.3",
		Sequence:      12,
		IssuedAtUnix:  time.Now().Unix(),
		ExpiresAtUnix: time.Now().Add(time.Hour).Unix(),
		Artifacts: map[string]FallbackArtifact{
			target: {SHA256: hash, Size: uint64(len(payload))},
		},
	}
	mux := http.NewServeMux()
	srv := httptest.NewTLSServer(mux)
	defer srv.Close()
	a := b.Artifacts[target]
	a.ArtifactURLs = []string{srv.URL + "/bin"}
	b.Artifacts[target] = a
	if err := SignFallbackBundle(b, keys[:2]...); err != nil {
		t.Fatal(err)
	}
	mux.HandleFunc("/manifest", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(b)
	})
	mux.HandleFunc("/bin", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(payload)
	})

	stageDir := t.TempDir()
	client := &FallbackClient{
		Trust:      trust,
		Mirrors:    []string{srv.URL + "/manifest"},
		HTTPClient: srv.Client(),
		StageDir:   stageDir,
	}
	res, err := client.StartupStage(t.Context(), "v0.0.2-alpha.1", 0)
	if err != nil {
		t.Fatal(err)
	}
	if res == nil || res.CoreVersion != "v0.0.3" || res.Sequence != 12 {
		t.Fatalf("unexpected stage result: %+v", res)
	}
	loaded, err := LoadStagedUpdate(stageDir)
	if err != nil {
		t.Fatal(err)
	}
	if loaded == nil || loaded.CoreVersion != "v0.0.3" || loaded.Sequence != 12 || loaded.ArtifactSHA256 != hash || loaded.StagedPath != res.StagedPath {
		t.Fatalf("unexpected loaded metadata: %+v", loaded)
	}
	// Tampering with staged_path in JSON must not redirect LoadStagedUpdate.
	raw, err := os.ReadFile(stagedMetaPath(stageDir))
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	doc["staged_path"] = filepath.Join(t.TempDir(), "evil.bin")
	tampered, _ := json.Marshal(doc)
	if err := os.WriteFile(stagedMetaPath(stageDir), tampered, 0o600); err != nil {
		t.Fatal(err)
	}
	loaded2, err := LoadStagedUpdate(stageDir)
	if err != nil {
		t.Fatal(err)
	}
	if loaded2.StagedPath != res.StagedPath {
		t.Fatalf("LoadStagedUpdate trusted JSON staged_path: got %q want %q", loaded2.StagedPath, res.StagedPath)
	}
}

func TestApplyAndRollbackStagedUpdate(t *testing.T) {
	dir := t.TempDir()
	targetExe := filepath.Join(dir, "salp.exe")
	oldData := []byte("old-salp-v0.0.2")
	newData := []byte("new-salp-v0.0.3")
	if err := os.WriteFile(targetExe, oldData, 0o755); err != nil {
		t.Fatal(err)
	}

	stageDir := t.TempDir()
	sum := sha256.Sum256(newData)
	hash := hex.EncodeToString(sum[:])
	binPath := stagedBinaryPath(stageDir, 3, hash)
	if err := os.WriteFile(binPath, newData, 0o600); err != nil {
		t.Fatal(err)
	}
	meta := StagedUpdate{
		CoreVersion:    "v0.0.3",
		Sequence:       3,
		ArtifactSHA256: hash,
		ArtifactSize:   uint64(len(newData)),
		StagedPath:     binPath,
		StagedAtUnix:   time.Now().Unix(),
	}
	if err := writeStagedMetadata(stageDir, meta); err != nil {
		t.Fatal(err)
	}

	res, err := ApplyStagedUpdate(targetExe, &meta)
	if err != nil {
		t.Fatal(err)
	}
	gotNew, err := os.ReadFile(targetExe)
	if err != nil || !bytes.Equal(gotNew, newData) {
		t.Fatalf("expected target executable updated, got=%q err=%v", gotNew, err)
	}
	gotBak, err := os.ReadFile(res.BackupPath)
	if err != nil || !bytes.Equal(gotBak, oldData) {
		t.Fatalf("expected backup executable preserved, got=%q err=%v", gotBak, err)
	}
	if after, err := LoadStagedUpdate(stageDir); err != nil || after != nil {
		t.Fatalf("expected staged.json cleared after apply, got=%+v err=%v", after, err)
	}

	if _, err := RollbackAppliedUpdate(targetExe); err != nil {
		t.Fatal(err)
	}
	gotRestored, err := os.ReadFile(targetExe)
	if err != nil || !bytes.Equal(gotRestored, oldData) {
		t.Fatalf("expected rollback to restore old executable, got=%q err=%v", gotRestored, err)
	}
	if BackupExecutablePath(targetExe) != "" {
		t.Fatal("expected backup file removed after rollback")
	}
	if err := os.WriteFile(targetExe+".failed", []byte("leftover"), 0o600); err != nil {
		t.Fatal(err)
	}
	CleanupFailedUpdateArtifact(targetExe)
	if _, err := os.Stat(targetExe + ".failed"); !os.IsNotExist(err) {
		t.Fatalf("expected .failed artifact cleaned up, err=%v", err)
	}
}

func TestApplyRejectsTamperedStagedBinary(t *testing.T) {
	dir := t.TempDir()
	targetExe := filepath.Join(dir, "salp.exe")
	oldData := []byte("original-exe")
	if err := os.WriteFile(targetExe, oldData, 0o755); err != nil {
		t.Fatal(err)
	}
	stageDir := t.TempDir()
	good := []byte("good-new-exe")
	sum := sha256.Sum256(good)
	hash := hex.EncodeToString(sum[:])
	binPath := stagedBinaryPath(stageDir, 5, hash)
	if err := os.WriteFile(binPath, []byte("tampered-exe"), 0o600); err != nil {
		t.Fatal(err)
	}
	meta := StagedUpdate{
		CoreVersion:    "v0.0.3",
		Sequence:       5,
		ArtifactSHA256: hash,
		ArtifactSize:   uint64(len(good)),
		StagedPath:     binPath,
	}
	if _, err := ApplyStagedUpdate(targetExe, &meta); err == nil {
		t.Fatal("expected ApplyStagedUpdate to reject tampered binary")
	}
	got, err := os.ReadFile(targetExe)
	if err != nil || !bytes.Equal(got, oldData) {
		t.Fatalf("target executable must remain untouched, got=%q err=%v", got, err)
	}
}

func TestCleanupBackupExecutable(t *testing.T) {
	dir := t.TempDir()
	targetExe := filepath.Join(dir, "salp.exe")
	if err := os.WriteFile(targetExe, []byte("current"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(targetExe+".old", []byte("old"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(targetExe+".prev", []byte("prev"), 0o755); err != nil {
		t.Fatal(err)
	}
	if !CleanupBackupExecutable(targetExe) {
		t.Fatal("expected CleanupBackupExecutable to report removing .old")
	}
	for _, leftover := range []string{targetExe + ".old", targetExe + ".prev"} {
		if _, err := os.Stat(leftover); !os.IsNotExist(err) {
			t.Fatalf("expected %s removed, err=%v", leftover, err)
		}
	}
	if got, err := os.ReadFile(targetExe); err != nil || string(got) != "current" {
		t.Fatalf("expected active executable untouched, err=%v got=%q", err, got)
	}
	if CleanupBackupExecutable(targetExe) {
		t.Fatal("expected second CleanupBackupExecutable call to return false")
	}
}
