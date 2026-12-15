package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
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
		return errors.New("missing fallback subcommand (pack-mirror | sign-mirror | verify-mirror)")
	}
	switch args[0] {
	case "pack-mirror":
		return fallbackPackMirror(args[1:])
	case "sign-mirror":
		return fallbackSignMirror(args[1:])
	case "verify-mirror":
		return fallbackVerifyMirror(args[1:])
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
	if err := os.MkdirAll(filepath.Join(*outDir, "cas"), 0o755); err != nil {
		return err
	}
	now := time.Now().UTC()
	b := updater.FallbackBundle{
		Schema:           "salp-fallback-v1",
		CoreVersion:      *version,
		Sequence:         *seq,
		MinCompatibleSeq: *minCompat,
		Platform:         *platform,
		Arch:             *arch,
		BootstrapPeers:   peers,
		ArtifactURLs:     artifactURLs,
		WebSeedBaseURLs:  webSeeds,
		IssuedAtUnix:     now.Unix(),
		ExpiresAtUnix:    now.Add(time.Duration(*ttlDays) * 24 * time.Hour).Unix(),
	}
	if *artifactPath != "" {
		raw, err := os.ReadFile(*artifactPath)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(raw)
		b.ArtifactSHA256 = hex.EncodeToString(sum[:])
		b.ArtifactSize = uint64(len(raw))
		const chunkSz = 256 * 1024
		for off := 0; off < len(raw); off += chunkSz {
			end := off + chunkSz
			if end > len(raw) {
				end = len(raw)
			}
			cSum := sha256.Sum256(raw[off:end])
			cHash := hex.EncodeToString(cSum[:])
			b.ChunkHashes = append(b.ChunkHashes, cHash)
			if err := os.WriteFile(filepath.Join(*outDir, "cas", cHash), raw[off:end], 0o644); err != nil {
				return err
			}
		}
	}
	outJSON, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return err
	}
	dst := filepath.Join(*outDir, "official-fallback.json")
	if err := os.WriteFile(dst, append(outJSON, '\n'), 0o644); err != nil {
		return err
	}
	fmt.Printf("packed fallback mirror tree -> %s (%d CAS chunks)\n", dst, len(b.ChunkHashes))
	return nil
}

func fallbackSignMirror(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: salpctl fallback sign-mirror <official-fallback.json> --key=<seed>...")
	}
	manifestPath := args[0]
	fs := flag.NewFlagSet("fallback sign-mirror", flag.ContinueOnError)
	var keys multiFlag
	fs.Var(&keys, "key", "offline root Ed25519 32-byte seed in hex or base64url (repeatable)")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if len(keys) == 0 {
		return errors.New("at least one --key is required")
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
		return errors.New("usage: salpctl fallback verify-mirror <official-fallback.json> --root=<pubkey>...")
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
	raw = strings.TrimSpace(raw)
	if b, err := hex.DecodeString(raw); err == nil {
		switch len(b) {
		case ed25519.SeedSize:
			return ed25519.NewKeyFromSeed(b), nil
		case ed25519.PrivateKeySize:
			return ed25519.PrivateKey(b), nil
		}
	}
	for _, enc := range []*base64.Encoding{base64.RawURLEncoding, base64.URLEncoding, base64.RawStdEncoding, base64.StdEncoding} {
		if b, err := enc.DecodeString(raw); err == nil {
			switch len(b) {
			case ed25519.SeedSize:
				return ed25519.NewKeyFromSeed(b), nil
			case ed25519.PrivateKeySize:
				return ed25519.PrivateKey(b), nil
			}
		}
	}
	return nil, errors.New("invalid ed25519 seed/key (expected 32-byte seed in hex or base64)")
}
