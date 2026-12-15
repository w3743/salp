package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
)

func TestFallbackPackSignAndVerifyCLI(t *testing.T) {
	dir := t.TempDir()
	binPath := filepath.Join(dir, "salpd-bin")
	if err := os.WriteFile(binPath, []byte("dummy-sealed-release-binary-content"), 0o700); err != nil {
		t.Fatal(err)
	}
	mirrorDir := filepath.Join(dir, "mirror")

	var pubB64 []string
	var privHex []string
	for i := 0; i < 3; i++ {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		pubB64 = append(pubB64, base64.RawURLEncoding.EncodeToString(pub))
		privHex = append(privHex, hex.EncodeToString(priv.Seed()))
	}

	if err := fallbackDevCommand([]string{
		"pack-mirror",
		"--artifact=" + binPath,
		"--version=2.1.0",
		"--seq=21",
		"--min-compat-seq=20",
		"--peer=udp://[2408:8207::1]:11010",
		"--webseed=https://salp-fallback.pages.dev/cas",
		"--out-dir=" + mirrorDir,
	}); err != nil {
		t.Fatalf("pack-mirror failed: %v", err)
	}

	manifestPath := filepath.Join(mirrorDir, "official-fallback.json")
	// Sign sequentially with root 0 and root 2 (2-of-3 air-gapped threshold workflow)
	if err := fallbackDevCommand([]string{"sign-mirror", manifestPath, "--key=" + privHex[0]}); err != nil {
		t.Fatalf("sign-mirror #1 failed: %v", err)
	}
	if err := fallbackDevCommand([]string{"sign-mirror", manifestPath, "--key=" + privHex[2]}); err != nil {
		t.Fatalf("sign-mirror #2 failed: %v", err)
	}

	// Verify against all 3 pinned offline roots
	if err := fallbackDevCommand([]string{
		"verify-mirror", manifestPath,
		"--min-seq=21",
		"--root=" + pubB64[0],
		"--root=" + pubB64[1],
		"--root=" + pubB64[2],
	}); err != nil {
		t.Fatalf("verify-mirror failed: %v", err)
	}
}
