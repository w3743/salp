package selfinstall

import (
	"os"
	"path/filepath"
	"testing"
)

func TestInstallFailurePreservesExistingAndUninstallCleansAll(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "bin", "salp.exe")
	src := filepath.Join(dir, "src", "salp.exe")
	if err := os.MkdirAll(filepath.Dir(src), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(src, []byte("good-v0.0.6"), 0o755); err != nil {
		t.Fatal(err)
	}

	// First install succeeds.
	if copied, err := installBinary(src, target); err != nil || !copied {
		t.Fatalf("first install failed: copied=%v err=%v", copied, err)
	}

	// Missing source during reinstall fails and leaves existing binary intact.
	if _, err := installBinary(filepath.Join(dir, "does-not-exist.exe"), target); err == nil {
		t.Fatal("expected error for missing source executable")
	}
	if got, err := os.ReadFile(target); err != nil || string(got) != "good-v0.0.6" {
		t.Fatalf("existing binary damaged on failed install: err=%v got=%q", err, got)
	}

	// Simulate leftover backup and interrupted temp files.
	for _, suffix := range []string{".old", ".prev", ".tmp"} {
		if err := os.WriteFile(target+suffix, []byte("leftover"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	removed, err := removeInstalledArtifacts(target)
	if err != nil || !removed {
		t.Fatalf("removeInstalledArtifacts failed: removed=%v err=%v", removed, err)
	}
	for _, p := range []string{target, target + ".old", target + ".prev", target + ".tmp"} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Fatalf("expected %s removed, stat err=%v", p, err)
		}
	}

	// Repeated uninstall is idempotent.
	removed, err = removeInstalledArtifacts(target)
	if err != nil || removed {
		t.Fatalf("repeated uninstall should be no-op: removed=%v err=%v", removed, err)
	}
}
