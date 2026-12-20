package updater

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
)

func TestStagedUpdateFailurePreservesOriginalExecutable(t *testing.T) {
	dir := t.TempDir()
	targetExe := filepath.Join(dir, "salp.exe")
	original := []byte("working-salp-v0.0.6-binary")
	if err := os.WriteFile(targetExe, original, 0o755); err != nil {
		t.Fatal(err)
	}

	// 1. Corrupt/truncated staged.json fails cleanly and leaves target untouched.
	stageDir := t.TempDir()
	if err := os.WriteFile(stagedMetaPath(stageDir), []byte(`{"core_version":"v0.0.7"`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadStagedUpdate(stageDir); err == nil {
		t.Fatal("expected corrupt staged.json error")
	}

	// 2. Valid metadata pointing to missing staged binary fails cleanly and preserves target.
	sum := sha256.Sum256([]byte("missing-binary"))
	meta := StagedUpdate{
		CoreVersion:    "v0.0.7",
		Sequence:       9,
		ArtifactSHA256: hex.EncodeToString(sum[:]),
		ArtifactSize:   14,
	}
	if err := writeStagedMetadata(stageDir, meta); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadStagedUpdate(stageDir); err == nil {
		t.Fatal("expected LoadStagedUpdate to fail when staged binary is missing")
	}
	meta.StagedPath = stagedBinaryPath(stageDir, meta.Sequence, meta.ArtifactSHA256)
	if _, err := ApplyStagedUpdate(targetExe, &meta); err == nil {
		t.Fatal("expected ApplyStagedUpdate to fail when staged binary is missing")
	}
	got, err := os.ReadFile(targetExe)
	if err != nil || !bytes.Equal(got, original) {
		t.Fatalf("original executable was modified on failed apply: err=%v len=%d", err, len(got))
	}

	// 3. Staged binary replaced with truncated bytes fails integrity check and preserves target.
	if err := os.WriteFile(meta.StagedPath, []byte("short"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ApplyStagedUpdate(targetExe, &meta); err == nil {
		t.Fatal("expected ApplyStagedUpdate to fail on truncated staged binary")
	}
	got, err = os.ReadFile(targetExe)
	if err != nil || !bytes.Equal(got, original) {
		t.Fatalf("original executable was modified on truncated apply: err=%v len=%d", err, len(got))
	}
}
