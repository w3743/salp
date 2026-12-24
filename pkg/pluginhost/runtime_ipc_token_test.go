package pluginhost

import (
	"encoding/base64"
	"os"
	"runtime"
	"testing"
)

// SALP-L34: the token channel and 0600 file gate of the dormant IPC runtime.
func TestIPCTokenHelpers(t *testing.T) {
	dir := t.TempDir()
	t1, err := GenerateIPCToken()
	if err != nil {
		t.Fatal(err)
	}
	t2, err := GenerateIPCToken()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := base64.RawURLEncoding.DecodeString(t1)
	if err != nil || len(raw) < 16 {
		t.Fatalf("token entropy: len=%d err=%v", len(raw), err)
	}
	if t1 == t2 {
		t.Fatal("token repeat")
	}
	tpath := dir + "/agent/token.txt"
	if err := WriteIPCTokenFile(tpath, t1); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(tpath)
	if err != nil {
		t.Fatal(err)
	}
	// Windows does not carry unix permission bits; the 0600 assertion is
	// unix-only (the file is still written atomically and exclusively).
	if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Fatalf("token file mode = %v", fi.Mode())
	}
}
