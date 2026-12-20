//go:build !windows

package selfinstall

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestUnixProfileUpsertAndRemove(t *testing.T) {
	dir := t.TempDir()
	profile := filepath.Join(dir, ".profile")
	if err := os.WriteFile(profile, []byte("export FOO=bar"), 0o644); err != nil {
		t.Fatal(err)
	}
	line := `export PATH="$HOME/.local/bin:$PATH" ` + pathMarker
	changed, err := upsertProfileLine(profile, line)
	if err != nil || !changed {
		t.Fatalf("expected upsert to update profile: changed=%v err=%v", changed, err)
	}
	// Idempotent second call
	changed, err = upsertProfileLine(profile, line)
	if err != nil || changed {
		t.Fatalf("expected idempotent upsert: changed=%v err=%v", changed, err)
	}
	raw, _ := os.ReadFile(profile)
	if !strings.Contains(string(raw), "export FOO=bar\n"+line) {
		t.Fatalf("unexpected profile contents: %q", string(raw))
	}

	changed, err = removeProfileMarker(profile)
	if err != nil || !changed {
		t.Fatalf("expected remove to strip marker: changed=%v err=%v", changed, err)
	}
	raw, _ = os.ReadFile(profile)
	if strings.Contains(string(raw), pathMarker) || !strings.Contains(string(raw), "export FOO=bar") {
		t.Fatalf("unexpected profile contents after remove: %q", string(raw))
	}
}
