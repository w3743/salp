package appctl

import (
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/w3743/salp/pkg/identity"
	"github.com/w3743/salp/pkg/updater"
)

type multiFlag []string

func (m *multiFlag) String() string { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error {
	*m = append(*m, strings.TrimSpace(v))
	return nil
}

func fallbackDevCommand(args []string) error {
	if len(args) == 0 {
		return errors.New("missing fallback subcommand (pack-mirror | sign-mirror | verify-mirror | verify-release)")
	}
	switch args[0] {
	case "pack-mirror":
		return fallbackPackMirror(args[1:])
	case "sign-mirror":
		return fallbackSignMirror(args[1:])
	case "verify-mirror":
		return fallbackVerifyMirror(args[1:])
	case "verify-release":
		return fallbackVerifyRelease(args[1:])
	default:
		return fmt.Errorf("unknown fallback subcommand %q", args[0])
	}
}

// fallbackPackMirror slices a release binary into static CAS chunks under <outDir>/cas/<sha256>
// and generates an unsigned <outDir>/official-fallback.json ready for offline 2/3 root signing
// and static upload to Cloudflare Pages / R2 / GitHub Pages / GitLab Pages.
func fallbackPackMirror(args []string) error {
	fs := flag.NewFlagSet("fallback pack-mirror", flag.ContinueOnError)
	artifactPath := fs.String("artifact", "", "path to sealed release binary")
	buildDir := fs.String("build-dir", "", "multi-platform build directory with <os>-<arch>/salp[.exe]")
	version := fs.String("version", "", "release semantic version")
	seq := fs.Uint64("seq", 0, "monotonically increasing release sequence")
	minCompat := fs.Uint64("min-compat-seq", 0, "minimum compatible sequence for bootstrap-only recovery")
	platform := fs.String("platform", runtime.GOOS, "target OS")
	arch := fs.String("arch", runtime.GOARCH, "target arch")
	outDir := fs.String("out-dir", "", "output directory for static mirror tree")
	ttlDays := fs.Int("ttl-days", 90, "manifest validity window in days")
	var peers, webSeeds, artifactURLs multiFlag
	fs.Var(&peers, "peer", "emergency signed bootstrap peer URI (repeatable)")
	fs.Var(&webSeeds, "webseed", "public HTTPS WebSeed /cas base URL (repeatable)")
	fs.Var(&artifactURLs, "artifact-url", "public HTTPS full binary mirror URL (repeatable)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *version == "" || *seq == 0 || *outDir == "" {
		return errors.New("--version, --seq, and --out-dir are required")
	}
	if fs.NArg() != 0 || *ttlDays < 1 || *ttlDays > 3650 || *minCompat > *seq {
		return errors.New("invalid trailing arguments, validity window, or compatibility sequence")
	}
	if *buildDir != "" && (*artifactPath != "" || len(artifactURLs) != 0 || len(webSeeds) == 0) {
		return errors.New("--build-dir requires --webseed and cannot be combined with --artifact or --artifact-url")
	}
	if err := os.MkdirAll(filepath.Join(*outDir, "cas"), 0o755); err != nil {
		return err
	}
	now := time.Now().UTC()
	b := updater.FallbackBundle{
		Schema: updater.FallbackSchemaV1, CoreVersion: *version, Sequence: *seq, MinCompatibleSeq: *minCompat,
		BootstrapPeers: peers, IssuedAtUnix: now.Unix(), ExpiresAtUnix: now.AddDate(0, 0, *ttlDays).Unix(),
	}
	filename := "official-fallback.json"
	chunkCount := 0
	if *buildDir != "" {
		filename = "official-fallback-v2.json"
		b.Schema = updater.FallbackSchemaV2
		b.Artifacts = make(map[string]updater.FallbackArtifact)
		entries, err := os.ReadDir(*buildDir)
		if err != nil {
			return err
		}
		for _, entry := range entries {
			if !entry.IsDir() {
				continue
			}
			target := strings.Replace(entry.Name(), "-", "/", 1)
			if !updater.FallbackTargetSupported(target) {
				continue
			}
			binary := "salp"
			if strings.HasPrefix(target, "windows/") {
				binary += ".exe"
			}
			a, err := packFallbackArtifact(filepath.Join(*buildDir, entry.Name(), binary), *outDir)
			if err != nil {
				return fmt.Errorf("%s: %w", target, err)
			}
			a.WebSeeds = webSeeds
			b.Artifacts[target] = a
			chunkCount += len(a.ChunkHashes)
		}
	} else {
		b.Platform, b.Arch = *platform, *arch
		b.ArtifactURLs, b.WebSeedBaseURLs = artifactURLs, webSeeds
		if *artifactPath != "" {
			a, err := packFallbackArtifact(*artifactPath, *outDir)
			if err != nil {
				return err
			}
			b.ArtifactSHA256, b.ArtifactSize, b.ChunkHashes = a.SHA256, a.Size, a.ChunkHashes
			chunkCount = len(a.ChunkHashes)
		}
	}
	if _, err := updater.CanonicalFallbackBytes(&b); err != nil {
		return err
	}
	outJSON, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return err
	}
	dst := filepath.Join(*outDir, filename)
	if err := os.WriteFile(dst, append(outJSON, '\n'), 0o644); err != nil {
		return err
	}
	fmt.Printf("packed fallback mirror tree -> %s (%d CAS chunks)\n", dst, chunkCount)
	return nil
}

func packFallbackArtifact(path, outDir string) (updater.FallbackArtifact, error) {
	var a updater.FallbackArtifact
	f, err := os.Open(path)
	if err != nil {
		return a, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return a, err
	}
	const limit = 256 << 20
	if !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > limit {
		return a, errors.New("expected a non-empty binary no larger than 256 MiB")
	}
	full := sha256.New()
	buf := make([]byte, 256<<10)
	for {
		n, err := io.ReadFull(f, buf)
		if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
			return a, err
		}
		if n > 0 {
			a.Size += uint64(n)
			if a.Size > limit {
				return a, errors.New("binary exceeds 256 MiB")
			}
			chunk := buf[:n]
			_, _ = full.Write(chunk)
			sum := sha256.Sum256(chunk)
			hash := hex.EncodeToString(sum[:])
			if err := os.WriteFile(filepath.Join(outDir, "cas", hash), chunk, 0o644); err != nil {
				return a, err
			}
			var gzBuf bytes.Buffer
			gw := gzip.NewWriter(&gzBuf)
			if _, err := gw.Write(chunk); err != nil {
				_ = gw.Close()
				return a, err
			}
			if err := gw.Close(); err != nil {
				return a, err
			}
			if err := os.WriteFile(filepath.Join(outDir, "cas", hash+".gz"), gzBuf.Bytes(), 0o644); err != nil {
				return a, err
			}
			a.ChunkHashes = append(a.ChunkHashes, hash)
		}
		if err != nil {
			break
		}
	}
	if a.Size != uint64(info.Size()) {
		return a, errors.New("binary size changed during packing")
	}
	a.SHA256 = hex.EncodeToString(full.Sum(nil))
	return a, nil
}

func fallbackSignMirror(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: salp fallback sign-mirror <official-fallback.json> (--key-file=<path>... | --key=<seed>...)")
	}
	manifestPath := args[0]
	fs := flag.NewFlagSet("fallback sign-mirror", flag.ContinueOnError)
	var keys, keyFiles multiFlag
	fs.Var(&keys, "key", "offline root Ed25519 32-byte seed in hex or base64url (repeatable; prefer --key-file to avoid shell history exposure)")
	fs.Var(&keyFiles, "key-file", "path to file containing offline root Ed25519 32-byte seed in hex or base64url (repeatable)")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if len(keys) == 0 && len(keyFiles) == 0 {
		return errors.New("at least one --key-file or --key is required")
	}
	raw, err := os.ReadFile(manifestPath)
	if err != nil {
		return err
	}
	var b updater.FallbackBundle
	if err := json.Unmarshal(raw, &b); err != nil {
		return err
	}
	var privs []ed25519.PrivateKey
	defer func() {
		for _, p := range privs {
			clear(p)
		}
	}()
	for _, kf := range keyFiles {
		info, err := os.Stat(kf)
		if err != nil {
			return fmt.Errorf("stat key file %q: %w", kf, err)
		}
		if !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > 4096 {
			return fmt.Errorf("key file %q must be a non-empty regular file <= 4096 bytes", kf)
		}
		seedBytes, err := os.ReadFile(kf)
		if err != nil {
			return fmt.Errorf("read key file %q: %w", kf, err)
		}
		priv, pErr := parseEd25519SeedBytes(seedBytes)
		clear(seedBytes)
		if pErr != nil {
			return fmt.Errorf("key file %q: %w", kf, pErr)
		}
		privs = append(privs, priv)
	}
	for _, k := range keys {
		priv, err := parseEd25519Seed(k)
		if err != nil {
			return err
		}
		privs = append(privs, priv)
	}
	// Preserve any existing signatures when offline roots sign sequentially on air-gapped machines!
	existing := append([]string(nil), b.RootSignatures...)
	if err := updater.SignFallbackBundle(&b, privs...); err != nil {
		return err
	}
	seen := map[string]bool{}
	merged := make([]string, 0, len(existing)+len(b.RootSignatures))
	for _, s := range append(existing, b.RootSignatures...) {
		if s != "" && !seen[s] {
			seen[s] = true
			merged = append(merged, s)
		}
	}
	b.RootSignatures = merged
	out, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(manifestPath, append(out, '\n'), 0o644); err != nil {
		return err
	}
	fmt.Printf("signed %s (%d total root signatures)\n", manifestPath, len(b.RootSignatures))
	return nil
}

func fallbackVerifyMirror(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: salp fallback verify-mirror <official-fallback.json> --root=<pubkey>...")
	}
	manifestPath := args[0]
	fs := flag.NewFlagSet("fallback verify-mirror", flag.ContinueOnError)
	minSeq := fs.Uint64("min-seq", 1, "minimum required release sequence")
	var roots multiFlag
	fs.Var(&roots, "root", "pinned root Ed25519 public key in base64url (repeatable)")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	ts := identity.NewTrustStore()
	for _, r := range roots {
		pub, err := base64.RawURLEncoding.DecodeString(r)
		if err != nil || len(pub) != ed25519.PublicKeySize {
			return fmt.Errorf("invalid base64url root public key %q", r)
		}
		if err := ts.AddRoot(ed25519.PublicKey(pub)); err != nil {
			return err
		}
	}
	raw, err := os.ReadFile(manifestPath)
	if err != nil {
		return err
	}
	var b updater.FallbackBundle
	if err := json.Unmarshal(raw, &b); err != nil {
		return err
	}
	if err := updater.VerifyFallbackBundle(&b, ts, *minSeq, time.Now()); err != nil {
		return err
	}
	fmt.Printf("OK: verified fallback bundle seq=%d version=%s (%d root signatures)\n", b.Sequence, b.CoreVersion, len(b.RootSignatures))
	return nil
}

func parseEd25519Seed(raw string) (ed25519.PrivateKey, error) {
	buf := []byte(raw)
	defer clear(buf)
	return parseEd25519SeedBytes(buf)
}

// parseEd25519SeedBytes decodes a hex or base64-encoded Ed25519 seed/private key
// from a mutable byte slice and clears temporary decode buffers before returning.
func parseEd25519SeedBytes(raw []byte) (ed25519.PrivateKey, error) {
	trimmed := bytes.TrimSpace(raw)
	hexBuf := make([]byte, hex.DecodedLen(len(trimmed)))
	if n, err := hex.Decode(hexBuf, trimmed); err == nil {
		priv, ok := ed25519KeyFromDecoded(hexBuf[:n])
		clear(hexBuf)
		if ok {
			return priv, nil
		}
	} else {
		clear(hexBuf)
	}
	for _, enc := range []*base64.Encoding{base64.RawURLEncoding, base64.URLEncoding, base64.RawStdEncoding, base64.StdEncoding} {
		decBuf := make([]byte, enc.DecodedLen(len(trimmed)))
		n, err := enc.Decode(decBuf, trimmed)
		if err == nil {
			priv, ok := ed25519KeyFromDecoded(decBuf[:n])
			clear(decBuf)
			if ok {
				return priv, nil
			}
		} else {
			clear(decBuf)
		}
	}
	return nil, errors.New("invalid ed25519 seed/key (expected 32-byte seed in hex or base64)")
}

func ed25519KeyFromDecoded(b []byte) (ed25519.PrivateKey, bool) {
	switch len(b) {
	case ed25519.SeedSize:
		return ed25519.NewKeyFromSeed(b), true
	case ed25519.PrivateKeySize:
		out := make(ed25519.PrivateKey, len(b))
		copy(out, b)
		return out, true
	default:
		return nil, false
	}
}
