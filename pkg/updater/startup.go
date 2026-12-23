package updater

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"time"
)

const maxStartupMirrors = 8

// StartupStage discovers signed v2 releases from configured mirrors. It stages
// only the newest compatible release; it never replaces the running binary,
// changes network membership, or falls back to an older download on failure.
func (c *FallbackClient) StartupStage(ctx context.Context, currentVersion string, localSeq uint64) (*FallbackResult, error) {
	current := parseUpdateVersion(currentVersion)
	if current == nil || !FallbackTargetSupported(runtime.GOOS+"/"+runtime.GOARCH) || c.StageDir == "" || c.Trust == nil || len(c.Trust.Roots()) < 3 {
		return nil, nil
	}

	type candidate struct {
		source string
		bundle *FallbackBundle
	}
	probeCtx, stop := context.WithTimeout(ctx, 4*time.Second)
	defer stop()
	hc := fallbackHTTPClient(c.HTTPClient, 4*time.Second, true)
	seen := make(map[string]bool)
	var mirrorURLs []string
	for _, source := range c.Mirrors {
		source = strings.TrimSpace(source)
		if !validFallbackURL(source) || seen[source] {
			continue
		}
		seen[source] = true
		mirrorURLs = append(mirrorURLs, source)
		if len(seen) == maxStartupMirrors {
			break
		}
	}
	peers := c.activePeerSources()
	totalProbes := len(mirrorURLs) + len(peers)
	if totalProbes == 0 {
		return nil, ErrFallbackUntrusted
	}
	found := make(chan candidate, totalProbes)
	for _, source := range mirrorURLs {
		source := source
		go func() {
			bundle, err := fetchFallbackManifest(probeCtx, hc, source)
			if err != nil {
				bundle = nil
			}
			found <- candidate{source, bundle}
		}()
	}
	for _, p := range peers {
		p := p
		go func() {
			bundle, err := p.FetchManifest(probeCtx)
			if err != nil {
				bundle = nil
			}
			found <- candidate{"peer:" + p.Label(), bundle}
		}()
	}
	var best candidate
	var conflict bool
	var trusted bool
	now := time.Now()
	if c.NowFn != nil {
		now = c.NowFn()
	}
	for i := 0; i < totalProbes; i++ {
		item := <-found
		b := item.bundle
		if b == nil || b.Schema != FallbackSchemaV2 || VerifyFallbackBundle(b, c.Trust, 0, now) != nil {
			continue
		}
		trusted = true
		_, match := b.artifactFor(runtime.GOOS, runtime.GOARCH)
		next := parseUpdateVersion(b.CoreVersion)
		if !match || b.Sequence <= localSeq || next == nil ||
			(len(current.pre) == 0 && len(next.pre) != 0) || next.compare(current) <= 0 {
			continue
		}
		if best.bundle == nil || b.Sequence > best.bundle.Sequence {
			best, conflict = item, false
		} else if b.Sequence == best.bundle.Sequence {
			a, _ := CanonicalFallbackBytes(b)
			z, _ := CanonicalFallbackBytes(best.bundle)
			conflict = conflict || !bytes.Equal(a, z)
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !trusted {
		return nil, ErrFallbackUntrusted
	}
	if conflict {
		return nil, errors.New("updater: conflicting signed manifests at the newest sequence")
	}
	if best.bundle == nil {
		return nil, nil
	}

	b := best.bundle
	selected, _ := b.artifactFor(runtime.GOOS, runtime.GOARCH)
	if err := os.MkdirAll(c.StageDir, 0o700); err != nil {
		return nil, err
	}
	p := stagedBinaryPath(c.StageDir, b.Sequence, selected.ArtifactSHA256)
	if !verifyStagedFile(p, selected) {
		data, err := c.downloadStartupArtifact(ctx, selected)
		if err != nil {
			return nil, err
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if err := atomicWriteFallbackArtifact(p, data); err != nil {
			return nil, err
		}
	}
	_ = SaveVerifiedManifest(c.StageDir, b)
	_ = writeStagedMetadata(c.StageDir, StagedUpdate{
		CoreVersion:    b.CoreVersion,
		Sequence:       b.Sequence,
		ArtifactSHA256: selected.ArtifactSHA256,
		ArtifactSize:   selected.ArtifactSize,
		StagedPath:     p,
		MirrorUsed:     best.source,
		StagedAtUnix:   now.Unix(),
	})
	return &FallbackResult{Action: FallbackActionArtifactStaged, MirrorUsed: best.source, CoreVersion: b.CoreVersion, Sequence: b.Sequence, StagedPath: p}, nil
}

// Reserve part of the overall deadline for direct download instead of letting
// slow WebSeeds consume it across every chunk and provider.
func (c *FallbackClient) downloadStartupArtifact(ctx context.Context, b *FallbackBundle) ([]byte, error) {
	hc := fallbackHTTPClient(c.HTTPClient, 7*time.Second, false)
	if len(b.ChunkHashes) == 0 || (len(b.WebSeedBaseURLs) == 0 && len(c.activePeerSources()) == 0) || len(b.ArtifactURLs) == 0 {
		return c.downloadVerifiedArtifact(ctx, hc, b)
	}
	chunkCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	chunkOnly := *b
	chunkOnly.ArtifactURLs = nil
	data, err := c.downloadVerifiedArtifact(chunkCtx, hc, &chunkOnly)
	cancel()
	if err == nil {
		return data, nil
	}
	wholeOnly := *b
	wholeOnly.WebSeedBaseURLs = nil
	return c.downloadVerifiedArtifact(ctx, hc, &wholeOnly)
}

func verifyStagedFile(p string, b *FallbackBundle) bool {
	fi, err := os.Lstat(p)
	if err != nil || !fi.Mode().IsRegular() || uint64(fi.Size()) != b.ArtifactSize {
		return false
	}
	f, err := os.Open(p)
	if err != nil {
		return false
	}
	defer f.Close()
	hash := sha256.New()
	n, err := io.Copy(hash, io.LimitReader(f, fi.Size()+1))
	return err == nil && n == fi.Size() && hex.EncodeToString(hash.Sum(nil)) == b.ArtifactSHA256
}

var releaseVersionPattern = regexp.MustCompile(`^v?(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$`)

type updateVersion struct {
	core []string
	pre  []string
}

func parseUpdateVersion(s string) *updateVersion {
	m := releaseVersionPattern.FindStringSubmatch(s)
	if m == nil {
		return nil
	}
	v := &updateVersion{core: m[1:4]}
	if m[4] != "" {
		v.pre = strings.Split(m[4], ".")
		for _, id := range v.pre {
			if len(id) > 1 && id[0] == '0' && numericID(id) {
				return nil
			}
		}
	}
	return v
}

func numericID(s string) bool {
	return strings.IndexFunc(s, func(c rune) bool { return c < '0' || c > '9' }) == -1
}

func compareVersionID(a, b string) int {
	an, bn := numericID(a), numericID(b)
	switch {
	case an && bn && len(a) != len(b):
		return len(a) - len(b)
	case an && !bn:
		return -1
	case !an && bn:
		return 1
	default:
		return strings.Compare(a, b)
	}
}

// IsNewerVersion reports whether candidate is a strictly newer semantic release
// version than current. Unparseable or "dev" strings return false.
func IsNewerVersion(candidate, current string) bool {
	c := parseUpdateVersion(strings.TrimSpace(candidate))
	cur := parseUpdateVersion(strings.TrimSpace(current))
	if c == nil || cur == nil {
		return false
	}
	return c.compare(cur) > 0
}

func (v *updateVersion) compare(other *updateVersion) int {
	if d := slices.CompareFunc(v.core, other.core, compareVersionID); d != 0 {
		return d
	}
	if (len(v.pre) == 0) != (len(other.pre) == 0) {
		if len(v.pre) == 0 {
			return 1
		}
		return -1
	}
	return slices.CompareFunc(v.pre, other.pre, compareVersionID)
}
