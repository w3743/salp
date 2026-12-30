package appctl

import (
	"compress/gzip"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/w3743/salp/pkg/updater"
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

func TestFallbackSignMirrorKeyFile(t *testing.T) {
	dir := t.TempDir()
	binPath := filepath.Join(dir, "salpd-bin")
	if err := os.WriteFile(binPath, []byte("dummy-keyfile-binary"), 0o700); err != nil {
		t.Fatal(err)
	}
	mirrorDir := filepath.Join(dir, "mirror")
	var pubB64 []string
	var keyFiles []string
	for i := 0; i < 3; i++ {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		pubB64 = append(pubB64, base64.RawURLEncoding.EncodeToString(pub))
		kf := filepath.Join(dir, "root-"+string(rune('1'+i))+".key")
		if err := os.WriteFile(kf, []byte(hex.EncodeToString(priv.Seed())+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		keyFiles = append(keyFiles, kf)
	}

	if err := fallbackDevCommand([]string{
		"pack-mirror",
		"--artifact=" + binPath,
		"--version=2.1.1",
		"--seq=22",
		"--webseed=https://salp-fallback.pages.dev/cas",
		"--out-dir=" + mirrorDir,
	}); err != nil {
		t.Fatalf("pack-mirror failed: %v", err)
	}
	manifestPath := filepath.Join(mirrorDir, "official-fallback.json")
	if err := fallbackDevCommand([]string{
		"sign-mirror", manifestPath,
		"--key-file=" + keyFiles[0],
		"--key-file=" + keyFiles[2],
	}); err != nil {
		t.Fatalf("sign-mirror --key-file failed: %v", err)
	}
	if err := fallbackDevCommand([]string{
		"verify-mirror", manifestPath,
		"--min-seq=22",
		"--root=" + pubB64[0],
		"--root=" + pubB64[1],
		"--root=" + pubB64[2],
	}); err != nil {
		t.Fatalf("verify-mirror failed: %v", err)
	}

	// Oversized key file must be rejected safely.
	bigKey := filepath.Join(dir, "too-big.key")
	if err := os.WriteFile(bigKey, make([]byte, 5000), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := fallbackDevCommand([]string{"sign-mirror", manifestPath, "--key-file=" + bigKey}); err == nil {
		t.Fatalf("expected oversized key file to be rejected")
	}
}

func TestFallbackPackV2(t *testing.T) {
	dir := t.TempDir()
	for platform, bin := range map[string]string{"linux-amd64": "salp", "windows-arm64": "salp.exe"} {
		if err := os.Mkdir(filepath.Join(dir, platform), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, platform, bin), []byte(platform), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	out := filepath.Join(dir, "out")
	if err := fallbackDevCommand([]string{"pack-mirror", "--build-dir=" + dir, "--out-dir=" + out, "--version=2.2.0", "--seq=22", "--webseed=https://example.org/cas"}); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(out, "official-fallback-v2.json"))
	if err != nil {
		t.Fatal(err)
	}
	var b updater.FallbackBundle
	if err := json.Unmarshal(raw, &b); err != nil {
		t.Fatal(err)
	}
	if b.Schema != updater.FallbackSchemaV2 || b.Platform != "" || len(b.Artifacts) != 2 {
		t.Fatalf("bad index %+v", b)
	}
	for platform, want := range map[string]string{"linux/amd64": "linux-amd64", "windows/arm64": "windows-arm64"} {
		a := b.Artifacts[platform]
		if a.Size != uint64(len(want)) || len(a.ChunkHashes) != 1 {
			t.Fatalf("bad artifact %+v", a)
		}
		raw, err := os.ReadFile(filepath.Join(out, "cas", a.ChunkHashes[0]))
		if err != nil || string(raw) != want {
			t.Fatalf("bad CAS data: %q (%v)", raw, err)
		}
		gf, err := os.Open(filepath.Join(out, "cas", a.ChunkHashes[0]+".gz"))
		if err != nil {
			t.Fatalf("missing gzipped CAS chunk: %v", err)
		}
		gr, err := gzip.NewReader(gf)
		if err != nil {
			_ = gf.Close()
			t.Fatalf("invalid gzipped CAS chunk: %v", err)
		}
		gunzipped, rErr := io.ReadAll(gr)
		_ = gr.Close()
		_ = gf.Close()
		if rErr != nil || string(gunzipped) != want {
			t.Fatalf("bad gunzipped CAS data: %q (%v)", gunzipped, rErr)
		}
	}
}
