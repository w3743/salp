package drive

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDriveHelperFunctions(t *testing.T) {
	if _, ok := IsPrivateOrLoopbackIP("127.0.0.1:1234"); !ok {
		t.Fatal("loopback should be private")
	}
	if _, ok := IsPrivateOrLoopbackIP("8.8.8.8:80"); ok {
		t.Fatal("public IP classified as private")
	}
	if _, ok := IsPrivateOrLoopbackIP("100.64.1.2:9"); !ok {
		t.Fatal("CGNAT should be private")
	}
	got := SanitizeFilename(`../../evil<file>?.txt`)
	if strings.ContainsAny(got, `/\<>?*`) || strings.Contains(got, "..") {
		t.Fatalf("unsafe filename %q", got)
	}
	dir := t.TempDir()
	first := UniqueTargetPath(dir, "a.txt")
	if err := os.WriteFile(first, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	second := UniqueTargetPath(dir, "a.txt")
	if second == first || filepath.Base(second) != "a (1).txt" {
		t.Fatalf("unique path = %q", second)
	}
}
