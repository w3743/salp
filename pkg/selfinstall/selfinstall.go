package selfinstall

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// Result describes the outcome of installing salp into the user's global bin directory.
type Result struct {
	InstalledPath string
	BinDir        string
	Copied        bool
	PathUpdated   bool
}

// UninstallResult describes the outcome of removing salp from the user's global bin directory.
type UninstallResult struct {
	RemovedPath   string
	BinDir        string
	RemovedBinary bool
	PathUpdated   bool
}

// InstallDir returns the per-user global binary directory for salp (no admin required).
func InstallDir() (string, error) {
	if runtime.GOOS == "windows" {
		if local := strings.TrimSpace(os.Getenv("LOCALAPPDATA")); local != "" {
			return filepath.Join(local, "Salp", "bin"), nil
		}
		cfg, err := os.UserConfigDir()
		if err != nil {
			return "", fmt.Errorf("resolve user config dir: %w", err)
		}
		return filepath.Join(cfg, "Salp", "bin"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve home dir: %w", err)
	}
	return filepath.Join(home, ".local", "bin"), nil
}

// TargetPath returns the installed executable path inside InstallDir.
func TargetPath() (string, error) {
	dir, err := InstallDir()
	if err != nil {
		return "", err
	}
	name := "salp"
	if runtime.GOOS == "windows" {
		name = "salp.exe"
	}
	return filepath.Join(dir, name), nil
}

// Install copies sourceExe (defaulting to the current executable) into the per-user
// global bin directory and ensures that directory is present on the user's PATH.
func Install(sourceExe string) (Result, error) {
	if sourceExe == "" {
		var err error
		sourceExe, err = os.Executable()
		if err != nil {
			return Result{}, fmt.Errorf("locate current executable: %w", err)
		}
	}
	if resolved, err := filepath.EvalSymlinks(sourceExe); err == nil {
		sourceExe = resolved
	}
	sourceExe, err := filepath.Abs(sourceExe)
	if err != nil {
		return Result{}, err
	}
	target, err := TargetPath()
	if err != nil {
		return Result{}, err
	}
	binDir := filepath.Dir(target)
	copied, err := installBinary(sourceExe, target)
	if err != nil {
		return Result{}, err
	}
	pathUpdated, err := ensureDirOnUserPath(binDir)
	if err != nil {
		return Result{InstalledPath: target, BinDir: binDir, Copied: copied}, err
	}
	return Result{
		InstalledPath: target,
		BinDir:        binDir,
		Copied:        copied,
		PathUpdated:   pathUpdated,
	}, nil
}

func removeInstalledArtifacts(target string) (bool, error) {
	removed := false
	for _, p := range []string{target, target + ".old", target + ".prev", target + ".tmp"} {
		if err := os.Remove(p); err == nil {
			if p == target {
				removed = true
			}
		} else if !errors.Is(err, os.ErrNotExist) && p == target {
			return false, err
		}
	}
	return removed, nil
}

// Uninstall removes the globally installed binary (and update backup/temp files) and
// removes InstallDir from the user's PATH.
func Uninstall() (UninstallResult, error) {
	target, err := TargetPath()
	if err != nil {
		return UninstallResult{}, err
	}
	binDir := filepath.Dir(target)
	removed, err := removeInstalledArtifacts(target)
	if err != nil {
		return UninstallResult{RemovedPath: target, BinDir: binDir}, err
	}
	pathUpdated, err := removeDirFromUserPath(binDir)
	if err != nil {
		return UninstallResult{RemovedPath: target, BinDir: binDir, RemovedBinary: removed}, err
	}
	return UninstallResult{
		RemovedPath:   target,
		BinDir:        binDir,
		RemovedBinary: removed,
		PathUpdated:   pathUpdated,
	}, nil
}

// EnsureInstalledBestEffort installs the current executable globally on first desktop
// launch unless disabled via SALP_NO_SELF_INSTALL=1 or running from a Go build/test binary.
func EnsureInstalledBestEffort() {
	if strings.TrimSpace(os.Getenv("SALP_NO_SELF_INSTALL")) == "1" {
		return
	}
	exe, err := os.Executable()
	if err != nil || shouldSkipSelfInstall(exe) {
		return
	}
	res, err := Install(exe)
	if err != nil {
		return
	}
	if res.Copied || res.PathUpdated {
		fmt.Fprintf(os.Stderr, "salp: installed global command at %s\n", res.InstalledPath)
	}
}

func shouldSkipSelfInstall(exe string) bool {
	lower := strings.ToLower(exe)
	return strings.Contains(lower, "go-build") ||
		strings.HasSuffix(lower, ".test") ||
		strings.HasSuffix(lower, ".test.exe")
}

func samePath(a, b string, caseInsensitive bool) bool {
	ca := strings.TrimRight(filepath.Clean(a), `/\`)
	cb := strings.TrimRight(filepath.Clean(b), `/\`)
	if caseInsensitive {
		return strings.EqualFold(ca, cb)
	}
	return ca == cb
}

func installBinary(sourceExe, targetPath string) (bool, error) {
	caseInsensitive := runtime.GOOS == "windows"
	if samePath(sourceExe, targetPath, caseInsensitive) {
		return false, nil
	}
	binDir := filepath.Dir(targetPath)
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		return false, fmt.Errorf("create install dir: %w", err)
	}
	tmpPath := targetPath + ".tmp"
	src, err := os.Open(sourceExe)
	if err != nil {
		return false, fmt.Errorf("open source executable: %w", err)
	}
	defer src.Close()
	mode := os.FileMode(0o755)
	if info, err := src.Stat(); err == nil && info.Mode().Perm() != 0 {
		mode = info.Mode().Perm() | 0o111
	}
	dst, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return false, fmt.Errorf("create temp executable: %w", err)
	}
	if _, err := io.Copy(dst, src); err != nil {
		_ = dst.Close()
		_ = os.Remove(tmpPath)
		return false, fmt.Errorf("copy executable: %w", err)
	}
	if err := dst.Sync(); err != nil {
		_ = dst.Close()
		_ = os.Remove(tmpPath)
		return false, fmt.Errorf("sync executable: %w", err)
	}
	if err := dst.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return false, fmt.Errorf("close executable: %w", err)
	}
	if runtime.GOOS == "windows" {
		prevPath := targetPath + ".prev"
		_ = os.Remove(prevPath)
		if _, err := os.Stat(targetPath); err == nil {
			if err := os.Rename(targetPath, prevPath); err != nil {
				_ = os.Remove(tmpPath)
				return false, fmt.Errorf("backup existing executable: %w", err)
			}
		}
		if err := os.Rename(tmpPath, targetPath); err != nil {
			_ = os.Rename(prevPath, targetPath)
			_ = os.Remove(tmpPath)
			return false, fmt.Errorf("activate installed executable: %w", err)
		}
		_ = os.Remove(prevPath)
		return true, nil
	}
	if err := os.Rename(tmpPath, targetPath); err != nil {
		_ = os.Remove(tmpPath)
		return false, fmt.Errorf("activate installed executable: %w", err)
	}
	return true, nil
}

func normPathEntry(s string, caseInsensitive bool) string {
	t := strings.TrimSpace(s)
	t = strings.TrimRight(t, `/\`)
	if caseInsensitive {
		t = strings.ToLower(t)
	}
	return t
}

func addPathEntry(raw, dir, sep string, caseInsensitive bool) (string, bool) {
	want := normPathEntry(dir, caseInsensitive)
	if want == "" {
		return raw, false
	}
	var kept []string
	for _, part := range strings.Split(raw, sep) {
		p := strings.TrimSpace(part)
		if p == "" {
			continue
		}
		if normPathEntry(p, caseInsensitive) == want {
			return raw, false
		}
		kept = append(kept, p)
	}
	kept = append(kept, dir)
	return strings.Join(kept, sep), true
}

func removePathEntry(raw, dir, sep string, caseInsensitive bool) (string, bool) {
	want := normPathEntry(dir, caseInsensitive)
	if want == "" || strings.TrimSpace(raw) == "" {
		return raw, false
	}
	var kept []string
	changed := false
	for _, part := range strings.Split(raw, sep) {
		p := strings.TrimSpace(part)
		if p == "" {
			continue
		}
		if normPathEntry(p, caseInsensitive) == want {
			changed = true
			continue
		}
		kept = append(kept, p)
	}
	if !changed {
		return raw, false
	}
	return strings.Join(kept, sep), true
}
