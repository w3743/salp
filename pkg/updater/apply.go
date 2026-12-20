package updater

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// StagedUpdate records metadata for a verified update binary stored in StageDir.
type StagedUpdate struct {
	CoreVersion    string `json:"core_version"`
	Sequence       uint64 `json:"sequence"`
	ArtifactSHA256 string `json:"artifact_sha256"`
	ArtifactSize   uint64 `json:"artifact_size"`
	StagedPath     string `json:"staged_path"`
	MirrorUsed     string `json:"mirror_used,omitempty"`
	StagedAtUnix   int64  `json:"staged_at_unix"`
}

// ApplyResult describes a completed executable swap.
type ApplyResult struct {
	CoreVersion string `json:"core_version"`
	Sequence    uint64 `json:"sequence"`
	TargetPath  string `json:"target_path"`
	BackupPath  string `json:"backup_path"`
}

func stagedMetaPath(stageDir string) string {
	return filepath.Join(stageDir, "staged.json")
}

func stagedBinaryPath(stageDir string, seq uint64, sha256Hex string) string {
	return filepath.Join(stageDir, fmt.Sprintf("salp-core-%d-%s.bin", seq, sha256Hex))
}

func writeStagedMetadata(stageDir string, meta StagedUpdate) error {
	raw, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(stageDir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(stageDir, "staged-*.json.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, stagedMetaPath(stageDir)); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// LoadStagedUpdate reads and re-verifies the staged update metadata and binary in stageDir.
// It returns (nil, nil) when no staged metadata file exists.
func LoadStagedUpdate(stageDir string) (*StagedUpdate, error) {
	if strings.TrimSpace(stageDir) == "" {
		return nil, nil
	}
	raw, err := os.ReadFile(stagedMetaPath(stageDir))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var meta StagedUpdate
	if err := json.Unmarshal(raw, &meta); err != nil {
		return nil, fmt.Errorf("updater: invalid staged metadata: %w", err)
	}
	if meta.Sequence == 0 || strings.TrimSpace(meta.CoreVersion) == "" || !ValidChunkHash(meta.ArtifactSHA256) || meta.ArtifactSize == 0 || meta.ArtifactSize > maxFallbackBinarySize {
		return nil, errors.New("updater: invalid staged update metadata fields")
	}
	// Never trust StagedPath from JSON; derive strictly from stageDir, sequence, and verified hash.
	meta.StagedPath = stagedBinaryPath(stageDir, meta.Sequence, meta.ArtifactSHA256)
	if !verifyStagedFile(meta.StagedPath, &FallbackBundle{ArtifactSHA256: meta.ArtifactSHA256, ArtifactSize: meta.ArtifactSize}) {
		return nil, errors.New("updater: staged update binary missing or failed integrity check")
	}
	return &meta, nil
}

func resolveExecutableTarget(targetExe string) (string, error) {
	if strings.TrimSpace(targetExe) == "" {
		return "", errors.New("updater: target executable path required")
	}
	abs, err := filepath.Abs(targetExe)
	if err != nil {
		return "", err
	}
	if resolved, err := filepath.EvalSymlinks(abs); err == nil && resolved != "" {
		abs = resolved
	}
	return abs, nil
}

// ApplyStagedUpdate re-verifies the staged binary, copies it onto the target executable's
// filesystem, backs up the existing executable to <target>.old, and atomically swaps it in.
func ApplyStagedUpdate(targetExe string, staged *StagedUpdate) (*ApplyResult, error) {
	if staged == nil {
		return nil, errors.New("updater: nil staged update")
	}
	if staged.Sequence == 0 || strings.TrimSpace(staged.CoreVersion) == "" || !ValidChunkHash(staged.ArtifactSHA256) || staged.ArtifactSize == 0 || staged.ArtifactSize > maxFallbackBinarySize {
		return nil, errors.New("updater: invalid staged update")
	}
	if !verifyStagedFile(staged.StagedPath, &FallbackBundle{ArtifactSHA256: staged.ArtifactSHA256, ArtifactSize: staged.ArtifactSize}) {
		return nil, errors.New("updater: staged binary failed integrity verification")
	}
	target, err := resolveExecutableTarget(targetExe)
	if err != nil {
		return nil, err
	}
	fi, err := os.Stat(target)
	if err != nil {
		return nil, fmt.Errorf("updater: stat target executable: %w", err)
	}
	if !fi.Mode().IsRegular() {
		return nil, errors.New("updater: target executable is not a regular file")
	}
	perm := fi.Mode().Perm()
	if runtime.GOOS != "windows" {
		perm |= 0o700
	}

	dir := filepath.Dir(target)
	src, err := os.Open(staged.StagedPath)
	if err != nil {
		return nil, fmt.Errorf("updater: open staged binary: %w", err)
	}
	defer src.Close()

	tmp, err := os.CreateTemp(dir, ".salp-update-*.tmp")
	if err != nil {
		return nil, fmt.Errorf("updater: create temp executable: %w", err)
	}
	tmpPath := tmp.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := io.Copy(tmp, io.LimitReader(src, int64(staged.ArtifactSize)+1)); err != nil {
		_ = tmp.Close()
		return nil, fmt.Errorf("updater: copy staged binary: %w", err)
	}
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return nil, fmt.Errorf("updater: set executable permissions: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return nil, fmt.Errorf("updater: sync temp executable: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return nil, fmt.Errorf("updater: close temp executable: %w", err)
	}

	backupPath := target + ".old"
	_ = os.Remove(backupPath)
	if err := os.Rename(target, backupPath); err != nil {
		return nil, fmt.Errorf("updater: backup current executable: %w", err)
	}
	if err := os.Rename(tmpPath, target); err != nil {
		_ = os.Rename(backupPath, target)
		return nil, fmt.Errorf("updater: swap new executable: %w", err)
	}
	cleanupTmp = false
	_ = os.Remove(stagedMetaPath(filepath.Dir(staged.StagedPath)))
	return &ApplyResult{
		CoreVersion: staged.CoreVersion,
		Sequence:    staged.Sequence,
		TargetPath:  target,
		BackupPath:  backupPath,
	}, nil
}

// RollbackAppliedUpdate restores <target>.old back to targetExe if present.
func RollbackAppliedUpdate(targetExe string) (string, error) {
	target, err := resolveExecutableTarget(targetExe)
	if err != nil {
		return "", err
	}
	backupPath := target + ".old"
	fi, err := os.Stat(backupPath)
	if err != nil || !fi.Mode().IsRegular() {
		return "", errors.New("updater: backup executable not found")
	}
	failedPath := target + ".failed"
	_ = os.Remove(failedPath)
	if err := os.Rename(target, failedPath); err != nil {
		return "", fmt.Errorf("updater: move current executable aside: %w", err)
	}
	if err := os.Rename(backupPath, target); err != nil {
		_ = os.Rename(failedPath, target)
		return "", fmt.Errorf("updater: restore backup executable: %w", err)
	}
	_ = os.Remove(failedPath)
	return target, nil
}

// BackupExecutablePath returns <target>.old when it exists as a regular file, or "".
func BackupExecutablePath(targetExe string) string {
	target, err := resolveExecutableTarget(targetExe)
	if err != nil {
		return ""
	}
	backupPath := target + ".old"
	fi, err := os.Stat(backupPath)
	if err != nil || !fi.Mode().IsRegular() {
		return ""
	}
	return backupPath
}

// CleanupFailedUpdateArtifact removes any leftover <target>.failed file while
// keeping <target>.old so post-restart rollback remains available until the next update.
func CleanupFailedUpdateArtifact(targetExe string) {
	target, err := resolveExecutableTarget(targetExe)
	if err != nil {
		return
	}
	_ = os.Remove(target + ".failed")
}

// CleanupBackupExecutable removes leftover <target>.old and <target>.prev backup files
// after a new version has launched cleanly. It returns true if <target>.old was removed.
func CleanupBackupExecutable(targetExe string) bool {
	target, err := resolveExecutableTarget(targetExe)
	if err != nil {
		return false
	}
	removedOld := false
	if err := os.Remove(target + ".old"); err == nil {
		removedOld = true
	}
	_ = os.Remove(target + ".prev")
	return removedOld
}
