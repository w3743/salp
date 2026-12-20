package selfinstall

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestAddAndRemovePathEntry(t *testing.T) {
	// Windows case-insensitive, trailing slash, duplicate handling.
	next, changed := addPathEntry(`C:\Windows\System32;C:\Users\me\AppData\Local\Salp\bin\`, `c:\users\me\appdata\local\salp\bin`, ";", true)
	if changed {
		t.Fatalf("expected no change for duplicate Windows PATH entry, got %q", next)
	}
	next, changed = addPathEntry(`C:\Windows\System32`, `C:\Users\me\AppData\Local\Salp\bin`, ";", true)
	if !changed || next != `C:\Windows\System32;C:\Users\me\AppData\Local\Salp\bin` {
		t.Fatalf("unexpected Windows add result: changed=%v next=%q", changed, next)
	}
	removed, changed := removePathEntry(next+`;C:\Other`, `c:\users\me\appdata\local\salp\bin\`, ";", true)
	if !changed || removed != `C:\Windows\System32;C:\Other` {
		t.Fatalf("unexpected Windows remove result: changed=%v removed=%q", changed, removed)
	}

	// Unix case-sensitive handling.
	next, changed = addPathEntry(`/usr/bin:/bin`, `/home/me/.local/bin`, ":", false)
	if !changed || next != `/usr/bin:/bin:/home/me/.local/bin` {
		t.Fatalf("unexpected Unix add result: changed=%v next=%q", changed, next)
	}
	next, changed = addPathEntry(`/usr/bin:/home/me/.local/bin`, `/home/me/.local/bin`, ":", false)
	if changed {
		t.Fatalf("expected no change for duplicate Unix PATH entry, got %q", next)
	}
	removed, changed = removePathEntry(next, `/home/me/.LOCAL/bin`, ":", false)
	if changed {
		t.Fatalf("expected Unix remove to be case-sensitive, got %q", removed)
	}
	removed, changed = removePathEntry(next, `/home/me/.local/bin`, ":", false)
	if !changed || removed != `/usr/bin` {
		t.Fatalf("unexpected Unix remove result: changed=%v removed=%q", changed, removed)
	}
}

func TestInstallBinaryFreshOverwriteAndSamePath(t *testing.T) {
	dir := t.TempDir()
	src1 := filepath.Join(dir, "dl", "salp.bin")
	if err := os.MkdirAll(filepath.Dir(src1), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(src1, []byte("v1"), 0o755); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(dir, "bin", "salp.bin")
	copied, err := installBinary(src1, target)
	if err != nil || !copied {
		t.Fatalf("fresh install failed: copied=%v err=%v", copied, err)
	}
	if got, _ := os.ReadFile(target); string(got) != "v1" {
		t.Fatalf("expected v1, got %q", got)
	}

	// Same path is a no-op.
	checkPath := target
	if runtime.GOOS == "windows" {
		checkPath = strings.ToUpper(target)
	}
	copied, err = installBinary(checkPath, target)
	if err != nil || copied {
		t.Fatalf("expected same-path no-op, copied=%v err=%v", copied, err)
	}

	// Overwrite updates target cleanly without leaving .prev/.tmp behind.
	src2 := filepath.Join(dir, "dl", "salp-v2.bin")
	if err := os.WriteFile(src2, []byte("v2"), 0o755); err != nil {
		t.Fatal(err)
	}
	copied, err = installBinary(src2, target)
	if err != nil || !copied {
		t.Fatalf("overwrite install failed: copied=%v err=%v", copied, err)
	}
	if got, _ := os.ReadFile(target); string(got) != "v2" {
		t.Fatalf("expected v2, got %q", got)
	}
	for _, leftover := range []string{target + ".tmp", target + ".prev"} {
		if _, err := os.Stat(leftover); !os.IsNotExist(err) {
			t.Fatalf("unexpected leftover file %s", leftover)
		}
	}
}

func TestShouldSkipSelfInstall(t *testing.T) {
	if !shouldSkipSelfInstall(`/tmp/go-build123/b001/salp`) {
		t.Fatal("expected go-build path to be skipped")
	}
	if !shouldSkipSelfInstall(`C:\Temp\node.test.exe`) {
		t.Fatal("expected .test.exe path to be skipped")
	}
	if shouldSkipSelfInstall(`C:\Users\me\Downloads\salp.exe`) {
		t.Fatal("expected normal Downloads executable not to be skipped")
	}
}
