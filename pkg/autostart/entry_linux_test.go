package autostart

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestOptInLinuxAndMovedExecutable(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	i := Item{ExecPath: filepath.Join(t.TempDir(), "salp $ 百分%"), Args: []string{"--data-dir", "/tmp/data dir"}}
	if p, err := i.Status(); err != nil || !p.Supported || p.Enabled {
		t.Fatal(p, err)
	}
	if p, err := i.Set(true); err != nil || !p.Enabled {
		t.Fatal(p, err)
	}
	p, err := entryPath()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(p)
	if err != nil || !strings.Contains(string(raw), `"desktop" "--autostart"`) || !strings.Contains(string(raw), "%%") {
		t.Fatalf("bad login item: %q %v", raw, err)
	}
	i.ExecPath = filepath.Join(t.TempDir(), "salp")
	if p, err := i.Status(); err != nil || p.Enabled {
		t.Fatal(p, err)
	}
	if p, err := i.Set(true); err != nil || !p.Enabled {
		t.Fatal(p, err)
	}
	if p, err := i.Set(false); err != nil || p.Enabled {
		t.Fatal(p, err)
	}
	if _, err = os.Stat(p); !os.IsNotExist(err) {
		t.Fatal("login item still exists", err)
	}
}
