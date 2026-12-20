//go:build !windows

package selfinstall

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
)

const pathMarker = "# salp-path"

func unixProfileTargets(home string) []string {
	targets := []string{filepath.Join(home, ".profile")}
	for _, rc := range []string{".zshrc", ".bashrc"} {
		p := filepath.Join(home, rc)
		if _, err := os.Stat(p); err == nil {
			targets = append(targets, p)
		}
	}
	return targets
}

func ensureDirOnUserPath(dir string) (bool, error) {
	if _, already := addPathEntry(os.Getenv("PATH"), dir, ":", false); !already {
		return false, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return false, err
	}
	line := `export PATH="$HOME/.local/bin:$PATH" ` + pathMarker
	updatedAny := false
	for _, p := range unixProfileTargets(home) {
		changed, err := upsertProfileLine(p, line)
		if err != nil {
			return updatedAny, err
		}
		if changed {
			updatedAny = true
		}
	}
	return updatedAny, nil
}

func removeDirFromUserPath(_ string) (bool, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return false, err
	}
	updatedAny := false
	for _, p := range unixProfileTargets(home) {
		changed, err := removeProfileMarker(p)
		if err != nil {
			return updatedAny, err
		}
		if changed {
			updatedAny = true
		}
	}
	return updatedAny, nil
}

func upsertProfileLine(path, line string) (bool, error) {
	raw, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	content := string(raw)
	if strings.Contains(content, pathMarker) {
		return false, nil
	}
	var b strings.Builder
	b.WriteString(content)
	if len(content) > 0 && !strings.HasSuffix(content, "\n") {
		b.WriteByte('\n')
	}
	b.WriteString(line)
	b.WriteByte('\n')
	return true, os.WriteFile(path, []byte(b.String()), 0o644)
}

func removeProfileMarker(path string) (bool, error) {
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	lines := strings.Split(string(raw), "\n")
	var kept []string
	changed := false
	for _, ln := range lines {
		if strings.Contains(ln, pathMarker) {
			changed = true
			continue
		}
		kept = append(kept, ln)
	}
	if !changed {
		return false, nil
	}
	return true, os.WriteFile(path, []byte(strings.Join(kept, "\n")), 0o644)
}
