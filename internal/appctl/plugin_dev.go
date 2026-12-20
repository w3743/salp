package appctl

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"google.golang.org/protobuf/encoding/protojson"

	"github.com/w3743/salp/pkg/identity"
	"github.com/w3743/salp/pkg/pluginhost"
	"github.com/w3743/salp/pkg/pluginhost/pb"
	"github.com/w3743/salp/pkg/sealer"
	"github.com/w3743/salp/pkg/updater"
)

func pluginDevCommand(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("missing plugin dev command")
	}
	switch args[0] {
	case "init":
		return pluginInit(args[1:])
	case "pack":
		return pluginPack(args[1:])
	case "publish":
		return pluginPublish(args[1:])
	case "revoke":
		return pluginRevoke(args[1:])
	case "official-sign":
		return pluginOfficialSign(args[1:])
	case "official-verify":
		return pluginOfficialVerify(args[1:])
	case "official-stage":
		return pluginOfficialStage(args[1:])
	case "official-activate":
		return pluginOfficialSlotAction("activate", args[1:])
	case "official-rollback":
		return pluginOfficialSlotAction("rollback", args[1:])
	default:
		return fmt.Errorf("unknown plugin dev command %q", args[0])
	}
}

func postCLIJSON(url string, payload any, out any) error {
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if csrf := strings.TrimSpace(os.Getenv("SALP_CSRF")); csrf != "" {
		req.Header.Set("X-Salp-CSRF", csrf)
	}
	resp, err := (&http.Client{Timeout: 60 * time.Second}).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	if out != nil {
		return json.Unmarshal(body, out)
	}
	return nil
}

func pluginOfficialStage(args []string) error {
	dir := "."
	for _, a := range args {
		if !strings.HasPrefix(a, "-") {
			dir = a
		}
	}
	base := strings.TrimRight(strings.TrimSpace(os.Getenv("SALP_API")), "/")
	if base == "" {
		return errors.New("SALP_API is required for official-stage")
	}
	manifestRaw, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err != nil {
		return err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	artifactPath := ""
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(strings.ToLower(e.Name()), ".wasm") {
			artifactPath = filepath.Join(dir, e.Name())
			break
		}
	}
	if artifactPath == "" {
		return errors.New("no .wasm artifact found")
	}
	artifact, err := os.ReadFile(artifactPath)
	if err != nil {
		return err
	}
	manifest, err := pluginhost.UnmarshalManifestJSON(manifestRaw)
	if err != nil {
		return err
	}
	var out map[string]any
	if err := postCLIJSON(base+"/api/official-plugin/stage", map[string]any{
		"plugin_id":       manifest.GetPluginId(),
		"artifact_base64": base64.StdEncoding.EncodeToString(artifact),
		"manifest":        json.RawMessage(manifestRaw),
	}, &out); err != nil {
		return err
	}
	pretty, _ := json.MarshalIndent(out, "", "  ")
	fmt.Println(string(pretty))
	return nil
}

func pluginOfficialSlotAction(action string, args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: salp plugin official-%s <plugin_id>", action)
	}
	base := strings.TrimRight(strings.TrimSpace(os.Getenv("SALP_API")), "/")
	if base == "" {
		return fmt.Errorf("SALP_API is required for official-%s", action)
	}
	var out map[string]any
	if err := postCLIJSON(base+"/api/official-plugin/"+action, map[string]any{"plugin_id": args[0]}, &out); err != nil {
		return err
	}
	pretty, _ := json.MarshalIndent(out, "", "  ")
	fmt.Println(string(pretty))
	return nil
}

func loadRootKey(spec string) (ed25519.PrivateKey, error) {
	spec = strings.TrimSpace(spec)
	if raw, err := hex.DecodeString(spec); err == nil {
		switch len(raw) {
		case ed25519.SeedSize:
			return ed25519.NewKeyFromSeed(raw), nil
		case ed25519.PrivateKeySize:
			return ed25519.PrivateKey(raw), nil
		}
	}
	if raw, err := base64.RawURLEncoding.DecodeString(spec); err == nil {
		switch len(raw) {
		case ed25519.SeedSize:
			return ed25519.NewKeyFromSeed(raw), nil
		case ed25519.PrivateKeySize:
			return ed25519.PrivateKey(raw), nil
		}
	}
	if raw, err := base64.StdEncoding.DecodeString(spec); err == nil {
		switch len(raw) {
		case ed25519.SeedSize:
			return ed25519.NewKeyFromSeed(raw), nil
		case ed25519.PrivateKeySize:
			return ed25519.PrivateKey(raw), nil
		}
	}
	return nil, fmt.Errorf("invalid Ed25519 private key encoding")
}

func pluginOfficialSign(args []string) error {
	manifestPath := ""
	outPath := ""
	var keys []string
	for _, a := range args {
		switch {
		case strings.HasPrefix(a, "--key="):
			keys = append(keys, strings.TrimPrefix(a, "--key="))
		case strings.HasPrefix(a, "--out="):
			outPath = strings.TrimPrefix(a, "--out=")
		case !strings.HasPrefix(a, "-"):
			manifestPath = a
		}
	}
	if manifestPath == "" || len(keys) == 0 {
		return errors.New("usage: salp plugin official-sign <manifest.json> --key=<seed> [--key=<seed>] [--out=...]")
	}
	raw, err := os.ReadFile(manifestPath)
	if err != nil {
		return err
	}
	manifest, err := pluginhost.UnmarshalManifestJSON(raw)
	if err != nil {
		return err
	}
	for _, spec := range keys {
		priv, err := loadRootKey(spec)
		if err != nil {
			return err
		}
		if err := pluginhost.AddOfficialSignature(manifest, priv); err != nil {
			return err
		}
	}
	out, err := pluginhost.MarshalManifestJSON(manifest)
	if err != nil {
		return err
	}
	if outPath == "" {
		outPath = manifestPath
	}
	if err := os.WriteFile(outPath, out, 0o644); err != nil {
		return err
	}
	fmt.Printf("signed official manifest %s@%s (%d signatures) -> %s\n",
		manifest.GetPluginId(), manifest.GetVersion(), len(manifest.GetOfficialSigChain()), outPath)
	return nil
}

func pluginOfficialVerify(args []string) error {
	manifestPath := ""
	var roots []string
	for _, a := range args {
		switch {
		case strings.HasPrefix(a, "--root="):
			roots = append(roots, strings.TrimPrefix(a, "--root="))
		case !strings.HasPrefix(a, "-"):
			manifestPath = a
		}
	}
	if manifestPath == "" || len(roots) == 0 {
		return errors.New("usage: salp plugin official-verify <manifest.json> --root=<base64url public key>...")
	}
	trust := identity.NewTrustStore()
	for _, spec := range roots {
		raw, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(spec))
		if err != nil {
			return err
		}
		if err := trust.AddRoot(raw); err != nil {
			return err
		}
	}
	raw, err := os.ReadFile(manifestPath)
	if err != nil {
		return err
	}
	manifest, err := pluginhost.UnmarshalManifestJSON(raw)
	if err != nil {
		return err
	}
	tier, err := pluginhost.VerifyPluginPackage(manifest, "", trust)
	if err != nil {
		return err
	}
	if tier != pb.TrustTier_TRUST_TIER_OFFICIAL {
		return fmt.Errorf("manifest is not official (tier=%v)", tier)
	}
	fmt.Printf("verified official manifest %s@%s\n", manifest.GetPluginId(), manifest.GetVersion())
	return nil
}

func pluginInit(args []string) error {
	lang := "go"
	dir := "salp-plugin"
	for _, a := range args {
		if strings.HasPrefix(a, "--lang=") {
			lang = strings.TrimPrefix(a, "--lang=")
		} else if !strings.HasPrefix(a, "-") {
			dir = a
		}
	}
	if lang != "go" && lang != "rust" {
		return fmt.Errorf("unsupported lang %q (use go or rust)", lang)
	}
	if err := os.MkdirAll(filepath.Join(dir, "src"), 0o755); err != nil {
		return err
	}
	readme := "# Salp WASM plugin\n\nBuild the artifact, then run `salp plugin pack`.\n"
	if err := os.WriteFile(filepath.Join(dir, "README.md"), []byte(readme), 0o644); err != nil {
		return err
	}
	if lang == "go" {
		goMod := "module salp-plugin\n\ngo 1.24\n"
		if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte(goMod), 0o644); err != nil {
			return err
		}
		src := `//go:build wasm

package appctl

// Minimal Salp WASM plugin using the host import module "salp".
func main() {
	// Host functions are imported from module "salp"; see specs/04_plugin_runtime.md.
}
`
		return os.WriteFile(filepath.Join(dir, "main.go"), []byte(src), 0o644)
	}
	cargo := `[package]
name = "salp-plugin"
version = "0.1.0"
edition = "2021"

[lib]
crate-type = ["cdylib"]
`
	if err := os.WriteFile(filepath.Join(dir, "Cargo.toml"), []byte(cargo), 0o644); err != nil {
		return err
	}
	src := `#![no_std]
#[no_mangle]
pub extern "C" fn salp_plugin_entry() {}
`
	return os.WriteFile(filepath.Join(dir, "src", "lib.rs"), []byte(src), 0o644)
}

func pluginPack(args []string) error {
	dir := "."
	artifact := ""
	id := ""
	name := ""
	version := "0.1.0"
	protocol := ""
	certPath := ""
	var runtime pb.RuntimeType = pb.RuntimeType_RUNTIME_WASM_SANDBOX
	var caps []*pb.Capability
	for _, a := range args {
		switch {
		case strings.HasPrefix(a, "--artifact="):
			artifact = strings.TrimPrefix(a, "--artifact=")
		case strings.HasPrefix(a, "--id="):
			id = strings.TrimPrefix(a, "--id=")
		case strings.HasPrefix(a, "--name="):
			name = strings.TrimPrefix(a, "--name=")
		case strings.HasPrefix(a, "--version="):
			version = strings.TrimPrefix(a, "--version=")
		case strings.HasPrefix(a, "--protocol="):
			protocol = strings.TrimPrefix(a, "--protocol=")
		case strings.HasPrefix(a, "--admission-cert="):
			certPath = strings.TrimPrefix(a, "--admission-cert=")
		case strings.HasPrefix(a, "--cap="):
			capType, scope, _ := strings.Cut(strings.TrimPrefix(a, "--cap="), ":")
			caps = append(caps, &pb.Capability{Type: capType, Scope: scope})
		case strings.HasPrefix(a, "--runtime="):
			switch strings.TrimPrefix(a, "--runtime=") {
			case "wasm":
				runtime = pb.RuntimeType_RUNTIME_WASM_SANDBOX
			case "builtin":
				runtime = pb.RuntimeType_RUNTIME_BUILTIN
			case "ipc":
				runtime = pb.RuntimeType_RUNTIME_NATIVE_IPC
			}
		case !strings.HasPrefix(a, "-"):
			dir = a
		}
	}
	if artifact == "" {
		entries, _ := os.ReadDir(dir)
		for _, e := range entries {
			if strings.HasSuffix(strings.ToLower(e.Name()), ".wasm") {
				artifact = filepath.Join(dir, e.Name())
				break
			}
		}
	}
	if artifact == "" {
		return fmt.Errorf("no .wasm artifact found in %s (use --artifact=)", dir)
	}
	raw, err := os.ReadFile(artifact)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(raw)
	artifactHash := hex.EncodeToString(sum[:])
	if id == "" {
		base := strings.TrimSuffix(filepath.Base(artifact), filepath.Ext(artifact))
		id = base
	}
	if name == "" {
		name = id
	}
	dataDir := os.Getenv("SALP_DATA_DIR")
	if dataDir == "" {
		if d, err := os.UserConfigDir(); err == nil {
			dataDir = filepath.Join(d, "salp", "salpd")
		}
	}
	seal, err := sealer.NewPlatformSealer(sealer.SealerConfig{Dir: filepath.Join(dataDir, "sealer")})
	if err != nil {
		return err
	}
	ident, err := identity.LoadOrInitIdentity(seal, filepath.Join(dataDir, "identity"))
	if err != nil {
		return err
	}
	pub, err := ident.PublicKey()
	if err != nil {
		return err
	}
	priv, err := ident.PrivateKey()
	if err != nil {
		return err
	}
	prefix := "/pub/" + pluginhost.PublisherKeyPrefix(pub) + "/" + name + "/" + version
	if protocol == "" {
		protocol = prefix + "/echo"
	}
	manifest := &pb.PluginManifest{
		PluginId: id, Name: name, Version: version, RuntimeType: runtime,
		ProtocolIds: []string{protocol}, Capabilities: caps,
		MinCoreVersion: pluginhost.DefaultMinCoreVersion, ArtifactSha256: artifactHash, ArtifactSize: uint64(len(raw)),
		PublisherPubkey: pub,
	}
	if certPath == "" {
		certPath = filepath.Join(dataDir, "identity", "admission.cert")
	}
	cert, err := os.ReadFile(certPath)
	if err != nil {
		return fmt.Errorf("read AdmissionCert %s (complete network join/enrollment first or pass --admission-cert=): %w", certPath, err)
	}
	manifest.AdmissionCert = cert
	if err := pluginhost.SignPluginManifestCommunity(manifest, priv); err != nil {
		return err
	}
	out, err := pluginhost.MarshalManifestJSON(manifest)
	if err != nil {
		return err
	}
	manifestPath := filepath.Join(dir, "manifest.json")
	if err := os.WriteFile(manifestPath, out, 0o644); err != nil {
		return err
	}
	fmt.Printf("packed plugin %s@%s manifest=%s sha256=%s\n", id, version, manifestPath, artifactHash)
	return nil
}

func pluginPublish(args []string) error {
	dir := "."
	for _, a := range args {
		if !strings.HasPrefix(a, "-") {
			dir = a
		}
	}
	raw, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err != nil {
		return fmt.Errorf("read manifest (run plugin pack first): %w", err)
	}
	manifest, err := pluginhost.UnmarshalManifestJSON(raw)
	if err != nil {
		return err
	}
	dataDir := os.Getenv("SALP_DATA_DIR")
	if dataDir == "" {
		if d, err := os.UserConfigDir(); err == nil {
			dataDir = filepath.Join(d, "salp", "salpd")
		}
	}
	seal, err := sealer.NewPlatformSealer(sealer.SealerConfig{Dir: filepath.Join(dataDir, "sealer")})
	if err != nil {
		return err
	}
	ident, err := identity.LoadOrInitIdentity(seal, filepath.Join(dataDir, "identity"))
	if err != nil {
		return err
	}
	pub, err := ident.PublicKey()
	if err != nil {
		return err
	}
	priv, err := ident.PrivateKey()
	if err != nil {
		return err
	}
	chunks := []string{strings.ToLower(manifest.GetArtifactSha256())}
	var artifactBytes []byte
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if strings.HasSuffix(strings.ToLower(e.Name()), ".wasm") {
			if artifact, rerr := os.ReadFile(filepath.Join(dir, e.Name())); rerr == nil && len(artifact) > 0 {
				chunks = chunkHashes(artifact)
				artifactBytes = artifact
			}
			break
		}
	}
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	entry := &pb.CommunityIndexEntry{
		Manifest:        manifest,
		ChunkHashes:     chunks,
		PublishedAtUnix: time.Now().Unix(),
		AdmissionCert:   manifest.GetAdmissionCert(),
		Nonce:           nonce,
	}
	if err := updater.SignCommunityEntry(entry, priv, pub); err != nil {
		return err
	}
	entryRaw, err := protojson.Marshal(entry)
	if err != nil {
		return err
	}
	if base := strings.TrimSpace(os.Getenv("SALP_API")); base != "" {
		base = strings.TrimRight(base, "/")
		csrfHeader := strings.TrimSpace(os.Getenv("SALP_CSRF"))
		if len(artifactBytes) > 0 {
			const chunkSize = 1 << 20
			for off := 0; off < len(artifactBytes); off += chunkSize {
				end := off + chunkSize
				if end > len(artifactBytes) {
					end = len(artifactBytes)
				}
				chunk := artifactBytes[off:end]
				sum := sha256.Sum256(chunk)
				hash := hex.EncodeToString(sum[:])
				creq, cerr := http.NewRequest(http.MethodPut, base+"/api/chunks/"+hash, bytes.NewReader(chunk))
				if cerr != nil {
					return cerr
				}
				if csrfHeader != "" {
					creq.Header.Set("X-Salp-CSRF", csrfHeader)
				}
				cresp, cerr := (&http.Client{Timeout: 30 * time.Second}).Do(creq)
				if cerr != nil {
					return cerr
				}
				_ = cresp.Body.Close()
				if cresp.StatusCode < 200 || cresp.StatusCode >= 300 {
					return fmt.Errorf("daemon rejected chunk %s: HTTP %d", hash, cresp.StatusCode)
				}
			}
		}
		req, err := http.NewRequest(http.MethodPost, base+"/api/community-index/merge", bytes.NewReader(entryRaw))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/json")
		if csrfHeader != "" {
			req.Header.Set("X-Salp-CSRF", csrfHeader)
		}
		resp, err := (&http.Client{Timeout: 30 * time.Second}).Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		var b bytes.Buffer
		_, _ = b.ReadFrom(resp.Body)
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return fmt.Errorf("daemon rejected publish: HTTP %d: %s", resp.StatusCode, strings.TrimSpace(b.String()))
		}
		fmt.Printf("published community plugin %s@%s: %s\n", manifest.GetPluginId(), manifest.GetVersion(), strings.TrimSpace(b.String()))
		return nil
	}
	fmt.Printf("publishing community plugin %s@%s to local index\n", manifest.GetPluginId(), manifest.GetVersion())
	indexDir := filepath.Join(dir, ".index")
	if err := os.MkdirAll(indexDir, 0o755); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(indexDir, manifest.GetPluginId()+"-"+manifest.GetVersion()+".json"), entryRaw, 0o644)
}

func chunkHashes(artifact []byte) []string {
	const chunkSize = 1 << 20
	var out []string
	for off := 0; off < len(artifact); off += chunkSize {
		end := off + chunkSize
		if end > len(artifact) {
			end = len(artifact)
		}
		sum := sha256.Sum256(artifact[off:end])
		out = append(out, hex.EncodeToString(sum[:]))
	}
	if len(out) == 0 {
		sum := sha256.Sum256(nil)
		out = append(out, hex.EncodeToString(sum[:]))
	}
	return out
}

func pluginRevoke(args []string) error {
	if len(args) < 2 {
		return errors.New("usage: salp plugin revoke <plugin_id> <version> [--dir=.] [--artifact-sha256=...]")
	}
	pluginID, version := args[0], args[1]
	dir := "."
	artifactHash := ""
	for _, a := range args[2:] {
		switch {
		case strings.HasPrefix(a, "--dir="):
			dir = strings.TrimPrefix(a, "--dir=")
		case strings.HasPrefix(a, "--artifact-sha256="):
			artifactHash = strings.TrimPrefix(a, "--artifact-sha256=")
		}
	}
	var cert []byte
	manifestRaw, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err == nil {
		manifest, merr := pluginhost.UnmarshalManifestJSON(manifestRaw)
		if merr != nil {
			return merr
		}
		if manifest.GetPluginId() != pluginID || manifest.GetVersion() != version {
			return fmt.Errorf("manifest in %s is %s@%s, not %s@%s", dir, manifest.GetPluginId(), manifest.GetVersion(), pluginID, version)
		}
		if artifactHash == "" {
			artifactHash = manifest.GetArtifactSha256()
		}
		cert = manifest.GetAdmissionCert()
	} else if artifactHash == "" {
		return fmt.Errorf("read manifest.json or pass --artifact-sha256: %w", err)
	}
	dataDir := os.Getenv("SALP_DATA_DIR")
	if dataDir == "" {
		if d, err := os.UserConfigDir(); err == nil {
			dataDir = filepath.Join(d, "salp", "salpd")
		}
	}
	seal, err := sealer.NewPlatformSealer(sealer.SealerConfig{Dir: filepath.Join(dataDir, "sealer")})
	if err != nil {
		return err
	}
	ident, err := identity.LoadOrInitIdentity(seal, filepath.Join(dataDir, "identity"))
	if err != nil {
		return err
	}
	pub, err := ident.PublicKey()
	if err != nil {
		return err
	}
	priv, err := ident.PrivateKey()
	if err != nil {
		return err
	}
	if len(cert) == 0 {
		cert, err = os.ReadFile(filepath.Join(dataDir, "identity", "admission.cert"))
		if err != nil {
			return fmt.Errorf("read AdmissionCert: %w", err)
		}
	}
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	rec := &updater.PublisherRevocation{
		PluginID: pluginID, Version: version, ArtifactSHA256: artifactHash,
		PublisherPubkey: pub, AdmissionCert: cert, Nonce: nonce,
		TimestampUnix: time.Now().Unix(),
	}
	if err := updater.SignPublisherRevocation(rec, priv); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return err
	}
	if base := strings.TrimSpace(os.Getenv("SALP_API")); base != "" {
		base = strings.TrimRight(base, "/")
		req, err := http.NewRequest(http.MethodPost, base+"/api/plugin-revocations", bytes.NewReader(raw))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/json")
		if csrf := strings.TrimSpace(os.Getenv("SALP_CSRF")); csrf != "" {
			req.Header.Set("X-Salp-CSRF", csrf)
		}
		resp, err := (&http.Client{Timeout: 30 * time.Second}).Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		var b bytes.Buffer
		_, _ = b.ReadFrom(resp.Body)
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return fmt.Errorf("daemon rejected revocation: HTTP %d: %s", resp.StatusCode, strings.TrimSpace(b.String()))
		}
		fmt.Printf("revoked %s@%s and broadcast to daemon: %s\n", pluginID, version, strings.TrimSpace(b.String()))
		return nil
	}
	if err := os.WriteFile(filepath.Join(dir, "revocation.json"), raw, 0o644); err != nil {
		return err
	}
	fmt.Printf("signed revocation for %s@%s written to revocation.json\n", pluginID, version)
	return nil
}
