package agentcli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRunMCPTokenFileAndStdinSources(t *testing.T) {
	dir := t.TempDir()
	tokenPath := filepath.Join(dir, "token")
	if err := os.WriteFile(tokenPath, []byte("tok-from-file\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SALP_TOKEN", "")

	// Missing token: required error.
	var errBuf bytes.Buffer
	if code := RunMCP([]string{"--transport", "stdio"}, strings.NewReader(""), &errBuf, &errBuf); code != 4 {
		t.Fatalf("missing token exit = %d, want 4", code)
	}
	if !strings.Contains(errBuf.String(), "required") {
		t.Fatalf("missing token message wrong: %q", errBuf.String())
	}

	// --token-file resolves without the required error.
	errBuf.Reset()
	RunMCP([]string{"--transport", "stdio", "--token-file", tokenPath}, strings.NewReader(""), &errBuf, &errBuf)
	if strings.Contains(errBuf.String(), "required") {
		t.Fatalf("token-file not honored: %q", errBuf.String())
	}

	// --token - reads stdin.
	errBuf.Reset()
	RunMCP([]string{"--transport", "stdio", "--token", "-"}, strings.NewReader("tok-stdin\n"), &errBuf, &errBuf)
	if strings.Contains(errBuf.String(), "required") {
		t.Fatalf("stdin token not honored: %q", errBuf.String())
	}
}
