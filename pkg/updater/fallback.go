package updater

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/w3743/salp/pkg/identity"
)

const (
	FallbackSchemaV1      = "salp-fallback-v1"
	FallbackSchemaV2      = "salp-fallback-v2"
	fallbackV2SignDomain  = "SALP-FALLBACK-V2:"
	fallbackSignDomain    = "SALP-FALLBACK-V1:"
	dohHintSignDomain     = "SALP-DOH-HINT-V2:"
	maxFallbackBundleSize = 512 * 1024        // 512 KiB max signed fallback JSON
	maxFallbackBinarySize = 256 * 1024 * 1024 // 256 MiB max core binary size
)

// ErrFallbackDowngrade indicates a mirror served an older or equal sequence than required.
var ErrFallbackDowngrade = errors.New("updater: fallback bundle sequence is not newer than local floor")

// ErrFallbackUntrusted indicates threshold root signature verification failed.
var ErrFallbackUntrusted = errors.New("updater: fallback bundle failed root threshold verification")

// ErrFallbackNoSources indicates no source was usable for probing: no mirror
// or peer source was configured, or no probe returned a manifest at all.
// Unlike ErrFallbackUntrusted, no bundle was presented whose signatures could
// be judged.
var ErrFallbackNoSources = errors.New("updater: no fallback source usable")

// FallbackAction describes what out-of-band recovery step was taken.
type FallbackAction string

const (
	FallbackActionNone               FallbackAction = "none_p2p_healthy"
	FallbackActionBootstrapRecovered FallbackAction = "bootstrap_peers_recovered"
	FallbackActionArtifactStaged     FallbackAction = "artifact_staged"
)

// FallbackBundle is hosted on untrusted free public static mirrors (Cloudflare Pages,
// GitHub Pages, GitLab Pages, Cloudflare R2). Authenticity and anti-downgrade are
// enforced strictly via 2/3 offline root threshold signatures and monotonic Sequence.
type FallbackBundle struct {
	Schema           string                      `json:"schema"`
	CoreVersion      string                      `json:"core_version"`
	Sequence         uint64                      `json:"sequence"`
	MinCompatibleSeq uint64                      `json:"min_compatible_seq"`
	Platform         string                      `json:"platform"`
	Arch             string                      `json:"arch"`
	BootstrapPeers   []string                    `json:"bootstrap_peers,omitempty"`
	ArtifactSHA256   string                      `json:"artifact_sha256,omitempty"`
	ArtifactSize     uint64                      `json:"artifact_size,omitempty"`
	ChunkHashes      []string                    `json:"chunk_hashes,omitempty"`
	ArtifactURLs     []string                    `json:"artifact_urls,omitempty"`
	WebSeedBaseURLs  []string                    `json:"web_seed_base_urls,omitempty"`
	IssuedAtUnix     int64                       `json:"issued_at_unix"`
	ExpiresAtUnix    int64                       `json:"expires_at_unix"`
	Artifacts        map[string]FallbackArtifact `json:"artifacts,omitempty"`
	RootSignatures   []string                    `json:"root_signatures"` // base64url Ed25519 signatures
}

// FallbackArtifact is a platform-specific binary in a signed v2 manifest.
type FallbackArtifact struct {
	SHA256       string   `json:"artifact_sha256"`
	Size         uint64   `json:"artifact_size"`
	ChunkHashes  []string `json:"chunk_hashes,omitempty"`
	ArtifactURLs []string `json:"artifact_urls,omitempty"`
	WebSeeds     []string `json:"webseeds,omitempty"`
}

type canonicalFallbackV2 struct {
	Schema           string                      `json:"schema"`
	CoreVersion      string                      `json:"core_version"`
	Sequence         uint64                      `json:"sequence"`
	MinCompatibleSeq uint64                      `json:"min_compatible_seq"`
	BootstrapPeers   []string                    `json:"bootstrap_peers"`
	Artifacts        map[string]FallbackArtifact `json:"artifacts"`
	IssuedAtUnix     int64                       `json:"issued_at_unix"`
	ExpiresAtUnix    int64                       `json:"expires_at_unix"`
}

func FallbackTargetSupported(target string) bool {
	switch target {
	case "linux/amd64", "linux/arm64", "windows/amd64", "windows/arm64", "darwin/arm64":
		return true
	}
	return false
}

func validateFallbackV2(b *FallbackBundle) error {
	if b.Platform != "" || b.Arch != "" || b.ArtifactSHA256 != "" || b.ArtifactSize != 0 || len(b.ChunkHashes)+len(b.ArtifactURLs)+len(b.WebSeedBaseURLs) != 0 {
		return errors.New("updater: v2 must not contain legacy artifact fields")
	}
	if b.Sequence == 0 || b.MinCompatibleSeq > b.Sequence || b.CoreVersion == "" || len(b.Artifacts) == 0 {
		return errors.New("updater: v2 requires a version, valid sequence and at least one artifact")
	}
	for target, a := range b.Artifacts {
		if !FallbackTargetSupported(target) || a.Size == 0 || a.Size > maxFallbackBinarySize || !ValidChunkHash(a.SHA256) || (len(a.ArtifactURLs) == 0 && (len(a.ChunkHashes) == 0 || len(a.WebSeeds) == 0)) {
			return fmt.Errorf("updater: invalid fallback artifact for %q", target)
		}
		for _, h := range a.ChunkHashes {
			if !ValidChunkHash(h) {
				return fmt.Errorf("updater: invalid chunk hash for %q", target)
			}
		}
		for _, ref := range append(append([]string(nil), a.ArtifactURLs...), a.WebSeeds...) {
			if !validFallbackURL(ref) {
				return fmt.Errorf("updater: invalid HTTPS mirror URL for %q", target)
			}
		}
	}
	return nil
}

func (b *FallbackBundle) artifactFor(platform, arch string) (*FallbackBundle, bool) {
	if b.Schema == FallbackSchemaV1 {
		return b, (b.Platform == "" || b.Platform == platform) && (b.Arch == "" || b.Arch == arch)
	}
	a, ok := b.Artifacts[platform+"/"+arch]
	if !ok {
		return b, false
	}
	local := *b
	local.ArtifactSHA256, local.ArtifactSize = a.SHA256, a.Size
	local.ChunkHashes, local.ArtifactURLs, local.WebSeedBaseURLs = a.ChunkHashes, a.ArtifactURLs, a.WebSeeds
	return &local, true
}

type canonicalFallbackPayload struct {
	Schema           string   `json:"schema"`
	CoreVersion      string   `json:"core_version"`
	Sequence         uint64   `json:"sequence"`
	MinCompatibleSeq uint64   `json:"min_compatible_seq"`
	Platform         string   `json:"platform"`
	Arch             string   `json:"arch"`
	BootstrapPeers   []string `json:"bootstrap_peers"`
	ArtifactSHA256   string   `json:"artifact_sha256"`
	ArtifactSize     uint64   `json:"artifact_size"`
	ChunkHashes      []string `json:"chunk_hashes"`
	ArtifactURLs     []string `json:"artifact_urls"`
	WebSeedBaseURLs  []string `json:"web_seed_base_urls"`
	IssuedAtUnix     int64    `json:"issued_at_unix"`
	ExpiresAtUnix    int64    `json:"expires_at_unix"`
}

// CanonicalFallbackBytes returns the domain-separated canonical bytes signed by offline roots.
func CanonicalFallbackBytes(b *FallbackBundle) ([]byte, error) {
	if b == nil {
		return nil, errors.New("updater: nil fallback bundle")
	}
	if b.Schema == FallbackSchemaV2 {
		if err := validateFallbackV2(b); err != nil {
			return nil, err
		}
		raw, err := json.Marshal(canonicalFallbackV2{Schema: b.Schema, CoreVersion: b.CoreVersion, Sequence: b.Sequence, MinCompatibleSeq: b.MinCompatibleSeq, BootstrapPeers: append([]string(nil), b.BootstrapPeers...), Artifacts: b.Artifacts, IssuedAtUnix: b.IssuedAtUnix, ExpiresAtUnix: b.ExpiresAtUnix})
		if err != nil {
			return nil, err
		}
		return append([]byte(fallbackV2SignDomain), raw...), nil
	}
	if (b.Schema != "" && b.Schema != FallbackSchemaV1) || len(b.Artifacts) != 0 {
		return nil, errors.New("updater: invalid v1 fallback schema")
	}
	raw, err := json.Marshal(canonicalFallbackPayload{
		Schema:           "salp-fallback-v1",
		CoreVersion:      b.CoreVersion,
		Sequence:         b.Sequence,
		MinCompatibleSeq: b.MinCompatibleSeq,
		Platform:         b.Platform,
		Arch:             b.Arch,
		BootstrapPeers:   append([]string(nil), b.BootstrapPeers...),
		ArtifactSHA256:   strings.ToLower(strings.TrimSpace(b.ArtifactSHA256)),
		ArtifactSize:     b.ArtifactSize,
		ChunkHashes:      append([]string(nil), b.ChunkHashes...),
		ArtifactURLs:     append([]string(nil), b.ArtifactURLs...),
		WebSeedBaseURLs:  append([]string(nil), b.WebSeedBaseURLs...),
		IssuedAtUnix:     b.IssuedAtUnix,
		ExpiresAtUnix:    b.ExpiresAtUnix,
	})
	if err != nil {
		return nil, err
	}
	return append([]byte(fallbackSignDomain), raw...), nil
}

// SignFallbackBundle signs b with one or more offline root Ed25519 private keys.
func SignFallbackBundle(b *FallbackBundle, rootPrivs ...ed25519.PrivateKey) error {
	if b == nil || len(rootPrivs) == 0 {
		return errors.New("updater: bundle and at least one root key required")
	}
	if b.Schema == "" {
		b.Schema = FallbackSchemaV1
	}
	payload, err := CanonicalFallbackBytes(b)
	if err != nil {
		return err
	}
	b.RootSignatures = make([]string, 0, len(rootPrivs))
	for _, priv := range rootPrivs {
		sig := ed25519.Sign(priv, payload)
		b.RootSignatures = append(b.RootSignatures, base64.RawURLEncoding.EncodeToString(sig))
	}
	return nil
}

// VerifyFallbackBundle verifies >= 2/3 threshold offline root signatures, expiry window,
// and anti-downgrade floor (b.Sequence >= minAllowedSeq).
func VerifyFallbackBundle(b *FallbackBundle, trust *identity.TrustStore, minAllowedSeq uint64, now time.Time) error {
	if b == nil || trust == nil {
		return ErrFallbackUntrusted
	}
	if b.Schema != FallbackSchemaV1 && b.Schema != FallbackSchemaV2 {
		return fmt.Errorf("%w: unsupported schema %q", ErrFallbackUntrusted, b.Schema)
	}
	roots := trust.Roots()
	if len(roots) == 0 {
		return fmt.Errorf("%w: empty trust store", ErrFallbackUntrusted)
	}
	payload, err := CanonicalFallbackBytes(b)
	if err != nil {
		return err
	}
	if !hasFallbackThreshold(roots, payload, b.RootSignatures) {
		return ErrFallbackUntrusted
	}

	if now.IsZero() {
		now = time.Now()
	}
	nowU := now.Unix()
	if b.IssuedAtUnix <= 0 || b.ExpiresAtUnix <= b.IssuedAtUnix {
		return fmt.Errorf("%w: invalid validity window", ErrFallbackUntrusted)
	}
	if nowU < b.IssuedAtUnix-300 || nowU > b.ExpiresAtUnix+300 {
		return fmt.Errorf("%w: fallback bundle expired or not yet valid", ErrFallbackUntrusted)
	}
	if b.Sequence < minAllowedSeq {
		return fmt.Errorf("%w: got seq=%d < min=%d", ErrFallbackDowngrade, b.Sequence, minAllowedSeq)
	}
	return nil
}

// SignDoHTXTHint creates a DNS TXT value signed by offline roots.
// Publish enough distinct signatures to satisfy the recovery root threshold.
func SignDoHTXTHint(seq uint64, manifestURL string, rootPrivs ...ed25519.PrivateKey) string {
	manifestURL = strings.TrimSpace(manifestURL)
	if !validFallbackURL(manifestURL) || strings.Contains(manifestURL, ";") || len(rootPrivs) == 0 {
		return ""
	}
	msg := []byte(fmt.Sprintf("%s%d|%s", dohHintSignDomain, seq, manifestURL))
	signatures := make([]string, 0, len(rootPrivs))
	for _, key := range rootPrivs {
		if len(key) != ed25519.PrivateKeySize {
			return ""
		}
		signatures = append(signatures, base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, msg)))
	}
	return fmt.Sprintf("v=salpfb2;seq=%d;url=%s;sig=%s", seq, manifestURL, strings.Join(signatures, ","))
}

func ParseAndVerifyDoHTXTHint(txt string, trust *identity.TrustStore, minSeq uint64) (uint64, string, error) {
	if trust == nil || len(txt) > 4096 {
		return 0, "", ErrFallbackUntrusted
	}
	roots := trust.Roots()
	if len(roots) < 2 {
		return 0, "", ErrFallbackUntrusted
	}
	fields := map[string]string{}
	for _, part := range strings.Split(strings.Trim(txt, `"`), ";") {
		k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
		if _, exists := fields[k]; !ok || exists {
			return 0, "", ErrFallbackUntrusted
		}
		fields[k] = v
	}
	if len(fields) != 4 || fields["v"] != "salpfb2" || !validFallbackURL(fields["url"]) {
		return 0, "", ErrFallbackUntrusted
	}
	seq, err := strconv.ParseUint(fields["seq"], 10, 64)
	if err != nil {
		return 0, "", ErrFallbackUntrusted
	}
	if seq < minSeq {
		return 0, "", ErrFallbackDowngrade
	}
	msg := []byte(fmt.Sprintf("%s%d|%s", dohHintSignDomain, seq, fields["url"]))
	if !hasFallbackThreshold(roots, msg, strings.Split(fields["sig"], ",")) {
		return 0, "", ErrFallbackUntrusted
	}
	return seq, fields["url"], nil
}

func hasFallbackThreshold(roots []ed25519.PublicKey, payload []byte, sigs []string) bool {
	if len(roots) == 0 {
		return false
	}
	decoded := make([][]byte, 0, len(sigs))
	for _, sig := range sigs {
		raw, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(sig))
		if err == nil && len(raw) == ed25519.SignatureSize {
			decoded = append(decoded, raw)
		}
	}
	valid := 0
	for _, root := range roots {
		for _, sig := range decoded {
			if ed25519.Verify(root, payload, sig) {
				valid++
				break
			}
		}
	}
	return valid >= (2*len(roots)+2)/3
}

func validFallbackURL(ref string) bool {
	u, err := url.Parse(ref)
	return err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil && u.Fragment == ""
}

func fallbackHTTPClient(hc *http.Client, timeout time.Duration, noRedirect bool) *http.Client {
	if hc == nil {
		hc = &http.Client{Timeout: timeout}
	}
	result := *hc
	check := hc.CheckRedirect
	result.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if noRedirect || !validFallbackURL(req.URL.String()) {
			return http.ErrUseLastResponse
		}
		if len(via) >= 10 {
			return errors.New("updater: too many fallback redirects")
		}
		if check != nil {
			return check(req, via)
		}
		return nil
	}
	return &result
}

// FallbackResult summarizes an out-of-band recovery run.
type FallbackResult struct {
	Action         FallbackAction `json:"action"`
	MirrorUsed     string         `json:"mirror_used,omitempty"`
	Sequence       uint64         `json:"sequence,omitempty"`
	CoreVersion    string         `json:"core_version,omitempty"`
	BootstrapPeers []string       `json:"bootstrap_peers,omitempty"`
	StagedPath     string         `json:"staged_path,omitempty"`
}

// FallbackClient queries free public mirrors ONLY when P2P is isolated or manually requested.
type FallbackClient struct {
	Trust       *identity.TrustStore
	Mirrors     []string
	PeerSources func() []PeerUpdateSource
	StageDir    string
	ChunkStore  *ChunkStore
	HTTPClient  *http.Client
	NowFn       func() time.Time
}

func (c *FallbackClient) activePeerSources() []PeerUpdateSource {
	if c == nil || c.PeerSources == nil {
		return nil
	}
	raw := c.PeerSources()
	if len(raw) == 0 {
		return nil
	}
	out := make([]PeerUpdateSource, 0, min(len(raw), maxStartupPeers))
	for _, p := range raw {
		if p == nil {
			continue
		}
		out = append(out, p)
		if len(out) >= maxStartupPeers {
			break
		}
	}
	return out
}

// CheckAndRecover enforces Salp's 3-stage out-of-band update rule:
//   - If p2pHealthy && !forceManual: returns immediately with zero external HTTP traffic.
//   - Otherwise polls shuffled free public mirrors, verifies 2/3 root signatures and
//     anti-downgrade sequence, and either hot-recovers signed bootstrap peers (if protocol
//     compatible and no newer binary is needed) or downloads & verifies the new binary.
func (c *FallbackClient) CheckAndRecover(ctx context.Context, p2pHealthy bool, forceManual bool, localSeq uint64) (*FallbackResult, error) {
	if p2pHealthy && !forceManual {
		return &FallbackResult{Action: FallbackActionNone, Sequence: localSeq}, nil
	}
	if c.Trust == nil {
		return nil, ErrFallbackUntrusted
	}
	if len(c.Mirrors) == 0 {
		return nil, errors.New("updater: no fallback public mirrors configured")
	}
	hc := fallbackHTTPClient(c.HTTPClient, 12*time.Second, false)
	now := time.Now()
	if c.NowFn != nil {
		now = c.NowFn()
	}

	// Shuffle public mirrors so no single free provider becomes a hard point of failure.
	order := append([]string(nil), c.Mirrors...)
	rand.Shuffle(len(order), func(i, j int) { order[i], order[j] = order[j], order[i] })
	// Prefer the v2 manifest across providers; only then try legacy mirrors.
	isV2 := func(ref string) bool {
		u, err := url.Parse(strings.TrimSpace(ref))
		return err == nil && filepath.Base(u.Path) == "official-fallback-v2.json"
	}
	sort.SliceStable(order, func(i, j int) bool { return isV2(order[i]) && !isV2(order[j]) })

	var lastErr error
	for _, mirrorURL := range order {
		mirrorURL = strings.TrimSpace(mirrorURL)
		if mirrorURL == "" {
			continue
		}
		bundle, err := fetchFallbackManifest(ctx, hc, mirrorURL)
		if err != nil {
			lastErr = err
			continue
		}
		if err := VerifyFallbackBundle(bundle, c.Trust, localSeq, now); err != nil {
			lastErr = err
			continue
		}

		// Case 1: Current binary version is still up-to-date (or compatible when only P2P seeds moved)
		// and no newer sequence binary is published -> hot-recover bootstrap peers in 2 KB!
		selected, targetMatch := bundle.artifactFor(runtime.GOOS, runtime.GOARCH)
		if bundle.Sequence == localSeq || ((!targetMatch || selected.ArtifactSHA256 == "") && localSeq >= bundle.MinCompatibleSeq) {
			return &FallbackResult{
				Action:         FallbackActionBootstrapRecovered,
				MirrorUsed:     mirrorURL,
				Sequence:       bundle.Sequence,
				CoreVersion:    bundle.CoreVersion,
				BootstrapPeers: append([]string(nil), bundle.BootstrapPeers...),
			}, nil
		}

		// Case 2: Newer sequence binary exists -> fetch via WebSeed chunks or full mirror URL,
		// strictly verifying SHA-256 before staging to disk for A/B slot activation.
		if !targetMatch {
			lastErr = fmt.Errorf("updater: fallback artifact not found for %s/%s", runtime.GOOS, runtime.GOARCH)
			continue
		}
		artifact, err := c.downloadVerifiedArtifact(ctx, hc, selected)
		if err != nil {
			lastErr = err
			continue
		}
		var stagedPath string
		if c.StageDir != "" {
			if err := os.MkdirAll(c.StageDir, 0o700); err != nil {
				return nil, err
			}
			// SALP-L33: recovery staging shares the startup naming scheme
			// (hash-suffixed binary plus staged.json) so LoadStagedUpdate can
			// read what CheckAndRecover wrote.
			stagedPath = stagedBinaryPath(c.StageDir, bundle.Sequence, selected.ArtifactSHA256)
			if err := atomicWriteFallbackArtifact(stagedPath, artifact); err != nil {
				return nil, err
			}
			if err := writeStagedMetadata(c.StageDir, StagedUpdate{
				CoreVersion:    bundle.CoreVersion,
				Sequence:       bundle.Sequence,
				ArtifactSHA256: selected.ArtifactSHA256,
				ArtifactSize:   selected.ArtifactSize,
				StagedPath:     stagedPath,
				MirrorUsed:     mirrorURL,
				StagedAtUnix:   now.Unix(),
			}); err != nil {
				return nil, err
			}
			// SALP-L33 parity: StartupStage also caches the verified manifest
			// so the recovered node can seed neighbors afterwards.
			_ = SaveVerifiedManifest(c.StageDir, bundle)
		}
		return &FallbackResult{
			Action:         FallbackActionArtifactStaged,
			MirrorUsed:     mirrorURL,
			Sequence:       bundle.Sequence,
			CoreVersion:    bundle.CoreVersion,
			BootstrapPeers: append([]string(nil), bundle.BootstrapPeers...),
			StagedPath:     stagedPath,
		}, nil
	}
	if lastErr == nil {
		lastErr = errors.New("updater: all fallback mirrors failed")
	}
	return nil, lastErr
}

func fetchFallbackManifest(ctx context.Context, hc *http.Client, url string) (*FallbackBundle, error) {
	if !validFallbackURL(url) {
		return nil, errors.New("updater: fallback mirror requires HTTPS")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("mirror %s HTTP %d", url, resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxFallbackBundleSize+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxFallbackBundleSize {
		return nil, errors.New("fallback manifest exceeds max size")
	}
	var b FallbackBundle
	if err := json.Unmarshal(raw, &b); err != nil {
		return nil, err
	}
	return &b, nil
}

func (c *FallbackClient) downloadVerifiedArtifact(ctx context.Context, hc *http.Client, b *FallbackBundle) ([]byte, error) {
	wantHash := strings.ToLower(strings.TrimSpace(b.ArtifactSHA256))
	if !ValidChunkHash(wantHash) || b.ArtifactSize > maxFallbackBinarySize {
		return nil, errors.New("updater: invalid artifact_sha256 in fallback bundle")
	}

	// Prefer chunk-by-chunk download from neighbors and WebSeeds (reuses local cached P2P chunks!).
	peers := c.activePeerSources()
	if len(b.ChunkHashes) > 0 && (len(b.WebSeedBaseURLs) > 0 || len(peers) > 0) {
		var assembled bytes.Buffer
		allOK := true
		for _, ch := range b.ChunkHashes {
			ch = strings.ToLower(strings.TrimSpace(ch))
			if !ValidChunkHash(ch) {
				allOK = false
				break
			}
			if c.ChunkStore != nil {
				if cached, err := c.ChunkStore.Get(ch); err == nil {
					if len(cached) > maxFallbackBinarySize-assembled.Len() {
						allOK = false
						break
					}
					assembled.Write(cached)
					continue
				}
			}
			var gotChunk []byte
			for _, p := range peers {
				if raw, err := p.FetchChunk(ctx, ch); err == nil && len(raw) > 0 {
					gotChunk = raw
					if c.ChunkStore != nil {
						_, _ = c.ChunkStore.Put(raw)
					}
					break
				}
			}
			if gotChunk == nil {
				for _, ws := range b.WebSeedBaseURLs {
					ws = strings.TrimRight(strings.TrimSpace(ws), "/")
					if !validFallbackURL(ws) {
						continue
					}
					if raw := fetchVerifiedChunk(ctx, hc, ws, ch); raw != nil {
						gotChunk = raw
						if c.ChunkStore != nil {
							_, _ = c.ChunkStore.Put(raw)
						}
						break
					}
				}
			}
			if gotChunk == nil || len(gotChunk) > maxFallbackBinarySize-assembled.Len() {
				allOK = false
				break
			}
			assembled.Write(gotChunk)
		}
		if allOK {
			data := assembled.Bytes()
			sum := sha256.Sum256(data)
			if hex.EncodeToString(sum[:]) == wantHash && (b.ArtifactSize == 0 || uint64(len(data)) == b.ArtifactSize) {
				return data, nil
			}
		}
	}

	// Fallback to whole-binary mirror URLs (e.g. GitHub Releases / GitLab Releases).
	for _, u := range b.ArtifactURLs {
		if !validFallbackURL(strings.TrimSpace(u)) {
			continue
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimSpace(u), nil)
		if err != nil {
			continue
		}
		resp, err := hc.Do(req)
		if err != nil {
			continue
		}
		raw, rErr := io.ReadAll(io.LimitReader(resp.Body, maxFallbackBinarySize+1))
		_ = resp.Body.Close()
		if rErr != nil || resp.StatusCode != http.StatusOK || len(raw) > maxFallbackBinarySize {
			continue
		}
		if b.ArtifactSize != 0 && uint64(len(raw)) != b.ArtifactSize {
			continue
		}
		sum := sha256.Sum256(raw)
		if hex.EncodeToString(sum[:]) == wantHash {
			return raw, nil
		}
	}
	return nil, errors.New("updater: failed downloading verified artifact from fallback mirrors")
}

func fetchVerifiedChunk(ctx context.Context, hc *http.Client, wsBase, wantHash string) []byte {
	const maxChunkBytes = 4 << 20
	// Prefer gzip-compressed CAS chunks (.gz) for ~60% smaller download traffic.
	if req, err := http.NewRequestWithContext(ctx, http.MethodGet, wsBase+"/"+wantHash+".gz", nil); err == nil {
		if resp, err := hc.Do(req); err == nil {
			if resp.StatusCode == http.StatusOK {
				if gr, gErr := gzip.NewReader(io.LimitReader(resp.Body, maxChunkBytes+1)); gErr == nil {
					plain, rErr := io.ReadAll(io.LimitReader(gr, maxChunkBytes+1))
					cErr := gr.Close()
					_ = resp.Body.Close()
					if rErr == nil && cErr == nil && len(plain) <= maxChunkBytes {
						sum := sha256.Sum256(plain)
						if hex.EncodeToString(sum[:]) == wantHash {
							return plain
						}
					}
				} else {
					_ = resp.Body.Close()
				}
			} else {
				_ = resp.Body.Close()
			}
		}
	}
	// Fallback to uncompressed CAS chunk for backward compatibility with older mirrors.
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, wsBase+"/"+wantHash, nil)
	if err != nil {
		return nil
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil
	}
	raw, rErr := io.ReadAll(io.LimitReader(resp.Body, maxChunkBytes+1))
	_ = resp.Body.Close()
	if rErr != nil || resp.StatusCode != http.StatusOK || len(raw) > maxChunkBytes {
		return nil
	}
	sum := sha256.Sum256(raw)
	if hex.EncodeToString(sum[:]) == wantHash {
		return raw
	}
	return nil
}

func atomicWriteFallbackArtifact(path string, data []byte) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".fb-stage-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		_ = tmp.Close()
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpName, 0o700); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// CheckMirrors verifies configured manifests without downloading artifacts,
// altering bootstrap peers or writing to disk.
func (c *FallbackClient) CheckMirrors(ctx context.Context, localSeq uint64) (map[string]any, error) {
	if c.Trust == nil {
		return nil, ErrFallbackUntrusted
	}
	var best *FallbackBundle
	hc := fallbackHTTPClient(c.HTTPClient, 3*time.Second, true)
	now := time.Now()
	if c.NowFn != nil {
		now = c.NowFn()
	}
	for _, ref := range c.Mirrors {
		if ctx.Err() != nil {
			break
		}
		b, err := fetchFallbackManifest(ctx, hc, ref)
		if err != nil || VerifyFallbackBundle(b, c.Trust, localSeq, now) != nil {
			continue
		}
		if best == nil || b.Sequence > best.Sequence || (b.Sequence == best.Sequence && len(b.Artifacts) > len(best.Artifacts)) {
			best = b
		}
	}
	if best == nil {
		return nil, ErrFallbackUntrusted
	}
	_, match := best.artifactFor(runtime.GOOS, runtime.GOARCH)
	return map[string]any{"sequence": best.Sequence, "version": best.CoreVersion, "platform": runtime.GOOS + "/" + runtime.GOARCH, "artifact_available": match}, nil
}
