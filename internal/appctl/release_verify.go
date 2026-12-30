package appctl

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/w3743/salp/pkg/identity"
	"github.com/w3743/salp/pkg/updater"
)

const (
	releaseVerifyModePending = "pending"
	releaseVerifyModeVerify  = "verify"
	maxReleaseBinaryBytes    = 256 << 20
	maxReleaseChunkBytes     = 4 << 20
	maxReleaseManifestBytes  = 512 << 10
)

type releaseTargetSpec struct {
	Target      string
	ArchiveName string
	BinaryName  string
	Format      string // "tar.gz" or "zip"
}

var expectedReleaseTargets = []releaseTargetSpec{
	{Target: "linux/amd64", ArchiveName: "salp-linux-amd64.tar.gz", BinaryName: "salp", Format: "tar.gz"},
	{Target: "linux/arm64", ArchiveName: "salp-linux-arm64.tar.gz", BinaryName: "salp", Format: "tar.gz"},
	{Target: "windows/amd64", ArchiveName: "salp-windows-amd64.zip", BinaryName: "salp.exe", Format: "zip"},
	{Target: "windows/arm64", ArchiveName: "salp-windows-arm64.zip", BinaryName: "salp.exe", Format: "zip"},
	{Target: "darwin/arm64", ArchiveName: "salp-darwin-arm64.tar.gz", BinaryName: "salp", Format: "tar.gz"},
}

type ReleaseVerifyFailure struct {
	Step     string `json:"step"`
	Category string `json:"category"`
	Target   string `json:"target,omitempty"`
	Mirror   string `json:"mirror,omitempty"`
	Message  string `json:"message"`
}

type ReleasePlatformReport struct {
	Target          string `json:"target"`
	ArchiveName     string `json:"archive_name"`
	ArchiveSize     uint64 `json:"archive_size,omitempty"`
	ArchiveSHA256   string `json:"archive_sha256,omitempty"`
	ChecksumOK      bool   `json:"checksum_ok"`
	BinaryName      string `json:"binary_name"`
	BinarySize      uint64 `json:"binary_size,omitempty"`
	BinarySHA256    string `json:"binary_sha256,omitempty"`
	ManifestMatched bool   `json:"manifest_matched"`
	OK              bool   `json:"ok"`
	ErrorCategory   string `json:"error_category,omitempty"`
	Error           string `json:"error,omitempty"`
}

type ReleaseMirrorPlatformReport struct {
	Target          string `json:"target"`
	ChunksExpected  int    `json:"chunks_expected"`
	ChunksVerified  int    `json:"chunks_verified"`
	AssembledSize   uint64 `json:"assembled_size,omitempty"`
	AssembledSHA256 string `json:"assembled_sha256,omitempty"`
	OK              bool   `json:"ok"`
	ErrorCategory   string `json:"error_category,omitempty"`
	Error           string `json:"error,omitempty"`
}

type ReleaseMirrorReport struct {
	MirrorURL     string                        `json:"mirror_url"`
	ManifestURL   string                        `json:"manifest_url"`
	CASBaseURL    string                        `json:"cas_base_url"`
	CoreVersion   string                        `json:"core_version,omitempty"`
	Sequence      uint64                        `json:"sequence,omitempty"`
	SignatureOK   bool                          `json:"signature_ok"`
	ManifestMatch bool                          `json:"manifest_match"`
	Platforms     []ReleaseMirrorPlatformReport `json:"platforms,omitempty"`
	OK            bool                          `json:"ok"`
	ErrorCategory string                        `json:"error_category,omitempty"`
	Error         string                        `json:"error,omitempty"`
}

type ReleaseVerifyReport struct {
	Mode             string                  `json:"mode"`
	Tag              string                  `json:"tag,omitempty"`
	ExpectedVersion  string                  `json:"expected_version"`
	ExpectedSequence uint64                  `json:"expected_sequence,omitempty"`
	PrevSequence     uint64                  `json:"prev_sequence,omitempty"`
	AllowSameSeq     bool                    `json:"allow_same_seq,omitempty"`
	MinSequence      uint64                  `json:"min_sequence,omitempty"`
	ReleaseDir       string                  `json:"release_dir"`
	ManifestPath     string                  `json:"manifest_path,omitempty"`
	ManifestPresent  bool                    `json:"manifest_present"`
	ManifestSigned   bool                    `json:"manifest_signed"`
	ManifestSeq      uint64                  `json:"manifest_sequence,omitempty"`
	ManifestVersion  string                  `json:"manifest_version,omitempty"`
	MinCompatSeq     uint64                  `json:"min_compatible_seq,omitempty"`
	SignatureCount   int                     `json:"signature_count,omitempty"`
	PendingItems     []string                `json:"pending_items,omitempty"`
	Platforms        []ReleasePlatformReport `json:"platforms"`
	Mirrors          []ReleaseMirrorReport   `json:"mirrors,omitempty"`
	Failures         []ReleaseVerifyFailure  `json:"failures,omitempty"`
	OK               bool                    `json:"ok"`
}

func (r *ReleaseVerifyReport) addFailure(step, category, target, mirror, msg string) {
	r.Failures = append(r.Failures, ReleaseVerifyFailure{
		Step:     step,
		Category: category,
		Target:   target,
		Mirror:   mirror,
		Message:  msg,
	})
}

type ReleaseVerifyOptions struct {
	Mode                  string
	Tag                   string
	Version               string
	Sequence              uint64
	PrevSequence          uint64
	AllowSameSeq          bool
	MinSequence           uint64
	ReleaseDir            string
	ManifestPath          string
	Roots                 []string
	Mirrors               []string
	AllowInsecureLoopback bool
	HTTPClient            *http.Client
	Now                   time.Time
}

func fallbackVerifyRelease(args []string) error {
	fs := flag.NewFlagSet("fallback verify-release", flag.ContinueOnError)
	mode := fs.String("mode", releaseVerifyModeVerify, "verification mode: pending or verify")
	tag := fs.String("tag", "", "release tag (e.g. v0.0.12)")
	version := fs.String("version", "", "expected semantic version (derived from --tag if omitted)")
	seq := fs.Uint64("seq", 0, "expected release sequence")
	prevSeq := fs.Uint64("prev-seq", 0, "previously published trusted sequence for monotonicity check")
	allowSameSeq := fs.Bool("allow-same-seq", false, "allow sequence == --prev-seq when re-verifying an already-published release")
	minSeq := fs.Uint64("min-seq", 0, "minimum allowed sequence for verify-mirror check (defaults to --seq or 1)")
	releaseDir := fs.String("release-dir", "", "local directory containing release archives and SHA256SUMS")
	manifestPath := fs.String("manifest", "", "explicit path to official-fallback-v2.json (defaults to <release-dir>/official-fallback-v2.json)")
	allowLoopback := fs.Bool("allow-insecure-loopback", false, "allow HTTP for loopback mirrors (testing only)")
	asJSON := fs.Bool("json", false, "emit structured JSON report")
	var roots, mirrors multiFlag
	fs.Var(&roots, "root", "pinned root Ed25519 public key in base64url (repeatable)")
	fs.Var(&mirrors, "mirror", "public mirror base URL or official-fallback-v2.json URL (repeatable)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("unexpected trailing arguments")
	}

	opts := ReleaseVerifyOptions{
		Mode:                  strings.ToLower(strings.TrimSpace(*mode)),
		Tag:                   strings.TrimSpace(*tag),
		Version:               strings.TrimSpace(*version),
		Sequence:              *seq,
		PrevSequence:          *prevSeq,
		AllowSameSeq:          *allowSameSeq,
		MinSequence:           *minSeq,
		ReleaseDir:            strings.TrimSpace(*releaseDir),
		ManifestPath:          strings.TrimSpace(*manifestPath),
		Roots:                 roots,
		Mirrors:               mirrors,
		AllowInsecureLoopback: *allowLoopback,
	}
	report, err := VerifyRelease(context.Background(), opts)
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(report)
	} else {
		printReleaseVerifyReport(os.Stdout, report)
	}
	return err
}

// VerifyRelease performs a strictly read-only audit of release archives,
// SHA256SUMS, extracted executables, optional/required signed manifest, and
// optional mirror CAS chunks.
func VerifyRelease(ctx context.Context, opts ReleaseVerifyOptions) (*ReleaseVerifyReport, error) {
	mode := opts.Mode
	if mode == "" {
		mode = releaseVerifyModeVerify
	}
	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}

	ver := opts.Version
	if ver == "" && opts.Tag != "" {
		ver = strings.TrimPrefix(opts.Tag, "v")
	}

	manifestPath := opts.ManifestPath
	if manifestPath == "" && opts.ReleaseDir != "" {
		manifestPath = filepath.Join(opts.ReleaseDir, "official-fallback-v2.json")
	}

	minSeq := opts.MinSequence
	if minSeq == 0 {
		if opts.Sequence > 0 {
			minSeq = opts.Sequence
		} else {
			minSeq = 1
		}
	}

	report := &ReleaseVerifyReport{
		Mode:             mode,
		Tag:              opts.Tag,
		ExpectedVersion:  ver,
		ExpectedSequence: opts.Sequence,
		PrevSequence:     opts.PrevSequence,
		AllowSameSeq:     opts.AllowSameSeq,
		MinSequence:      minSeq,
		ReleaseDir:       opts.ReleaseDir,
		ManifestPath:     manifestPath,
	}

	if mode != releaseVerifyModePending && mode != releaseVerifyModeVerify {
		report.addFailure("input", "invalid_input", "", "", fmt.Sprintf("unsupported mode %q (expected pending or verify)", mode))
		return report, finalizeReport(report)
	}
	if opts.ReleaseDir == "" {
		report.addFailure("input", "invalid_input", "", "", "--release-dir is required")
		return report, finalizeReport(report)
	}
	if ver == "" {
		report.addFailure("input", "invalid_input", "", "", "--tag or --version is required")
		return report, finalizeReport(report)
	}
	if opts.Tag != "" && opts.Version != "" && strings.TrimPrefix(opts.Tag, "v") != opts.Version {
		report.addFailure("input", "version_mismatch", "", "", fmt.Sprintf("tag %q does not match version %q", opts.Tag, opts.Version))
		return report, finalizeReport(report)
	}

	// Build TrustStore if roots were supplied.
	var trust *identity.TrustStore
	if len(opts.Roots) > 0 {
		ts := identity.NewTrustStore()
		for _, r := range opts.Roots {
			pub, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(r))
			if err != nil || len(pub) != ed25519.PublicKeySize {
				report.addFailure("input", "invalid_input", "", "", fmt.Sprintf("invalid base64url root public key %q", r))
				return report, finalizeReport(report)
			}
			if err := ts.AddRoot(ed25519.PublicKey(pub)); err != nil {
				report.addFailure("input", "invalid_input", "", "", fmt.Sprintf("duplicate or invalid root public key: %v", err))
				return report, finalizeReport(report)
			}
		}
		trust = ts
	} else if mode == releaseVerifyModeVerify {
		report.addFailure("input", "invalid_input", "", "", "verify mode requires at least one --root public key")
	}

	// Step 1: Inventory release-dir, verify SHA256SUMS, extract executables into isolated temp dir.
	archiveSums, err := parseSHA256Sums(filepath.Join(opts.ReleaseDir, "SHA256SUMS"))
	if err != nil {
		report.addFailure("checksums", "checksum_mismatch", "", "", fmt.Sprintf("SHA256SUMS: %v", err))
	}
	archivePresent := map[string]int{}
	entries, err := os.ReadDir(opts.ReleaseDir)
	if err != nil {
		report.addFailure("release_dir", "missing_artifact", "", "", fmt.Sprintf("read release-dir: %v", err))
		return report, finalizeReport(report)
	}
	expectedArchives := map[string]releaseTargetSpec{}
	for _, spec := range expectedReleaseTargets {
		expectedArchives[spec.ArchiveName] = spec
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if !strings.HasPrefix(name, "salp-") {
			continue
		}
		archivePresent[name]++
		if _, known := expectedArchives[name]; !known {
			report.addFailure("release_dir", "unexpected_artifact", "", "", fmt.Sprintf("unexpected release archive %q", name))
		}
	}
	if len(archiveSums) > 0 {
		for name := range archiveSums {
			if _, known := expectedArchives[name]; !known {
				report.addFailure("checksums", "unexpected_artifact", "", "", fmt.Sprintf("SHA256SUMS contains unexpected entry %q", name))
			}
		}
	}

	tmpDir, err := os.MkdirTemp("", "salp-release-verify-*")
	if err != nil {
		report.addFailure("extract", "invalid_archive", "", "", fmt.Sprintf("create temp dir: %v", err))
		return report, finalizeReport(report)
	}
	defer os.RemoveAll(tmpDir)

	platformIdx := make(map[string]int, len(expectedReleaseTargets))
	for _, spec := range expectedReleaseTargets {
		pr := ReleasePlatformReport{
			Target:      spec.Target,
			ArchiveName: spec.ArchiveName,
			BinaryName:  spec.BinaryName,
		}
		count := archivePresent[spec.ArchiveName]
		if count == 0 {
			pr.ErrorCategory = "missing_artifact"
			pr.Error = "archive missing in release-dir"
			report.addFailure("archive", "missing_artifact", spec.Target, "", fmt.Sprintf("missing %s", spec.ArchiveName))
			platformIdx[spec.Target] = len(report.Platforms)
			report.Platforms = append(report.Platforms, pr)
			continue
		}
		if count > 1 {
			pr.ErrorCategory = "duplicate_artifact"
			pr.Error = fmt.Sprintf("archive appeared %d times", count)
			report.addFailure("archive", "duplicate_artifact", spec.Target, "", pr.Error)
			platformIdx[spec.Target] = len(report.Platforms)
			report.Platforms = append(report.Platforms, pr)
			continue
		}

		archivePath := filepath.Join(opts.ReleaseDir, spec.ArchiveName)
		aSize, aSHA, hErr := hashFileSHA256(archivePath)
		if hErr != nil {
			pr.ErrorCategory = "invalid_archive"
			pr.Error = hErr.Error()
			report.addFailure("archive", "invalid_archive", spec.Target, "", hErr.Error())
			platformIdx[spec.Target] = len(report.Platforms)
			report.Platforms = append(report.Platforms, pr)
			continue
		}
		pr.ArchiveSize = aSize
		pr.ArchiveSHA256 = aSHA

		if len(archiveSums) > 0 {
			wantSum, ok := archiveSums[spec.ArchiveName]
			if !ok {
				pr.ErrorCategory = "checksum_mismatch"
				pr.Error = "missing entry in SHA256SUMS"
				report.addFailure("checksums", "checksum_mismatch", spec.Target, "", fmt.Sprintf("%s missing from SHA256SUMS", spec.ArchiveName))
			} else if wantSum != aSHA {
				pr.ErrorCategory = "checksum_mismatch"
				pr.Error = fmt.Sprintf("archive sha256 mismatch: got %s want %s", aSHA, wantSum)
				report.addFailure("checksums", "checksum_mismatch", spec.Target, "", pr.Error)
			} else {
				pr.ChecksumOK = true
			}
		}

		outBin := filepath.Join(tmpDir, strings.ReplaceAll(spec.Target, "/", "-")+"-"+spec.BinaryName)
		bSize, bSHA, xErr := extractAndHashBinary(archivePath, spec, outBin)
		if xErr != nil {
			if pr.ErrorCategory == "" {
				pr.ErrorCategory = "invalid_archive"
				pr.Error = xErr.Error()
			}
			report.addFailure("extract", "invalid_archive", spec.Target, "", xErr.Error())
		} else {
			pr.BinarySize = bSize
			pr.BinarySHA256 = bSHA
		}

		platformIdx[spec.Target] = len(report.Platforms)
		report.Platforms = append(report.Platforms, pr)
	}

	// Step 2: Load and verify manifest.
	var localBundle *updater.FallbackBundle
	manifestRaw, mErr := os.ReadFile(manifestPath)
	if errors.Is(mErr, os.ErrNotExist) {
		report.ManifestPresent = false
		if mode == releaseVerifyModePending {
			report.PendingItems = append(report.PendingItems, "official-fallback-v2.json missing (pending signing)")
		} else {
			report.addFailure("manifest", "manifest_missing", "", "", fmt.Sprintf("missing %s", manifestPath))
		}
	} else if mErr != nil {
		report.addFailure("manifest", "manifest_missing", "", "", fmt.Sprintf("read manifest: %v", mErr))
	} else if len(manifestRaw) > maxReleaseManifestBytes {
		report.addFailure("manifest", "content_mismatch", "", "", "manifest exceeds max size")
	} else {
		var b updater.FallbackBundle
		if err := json.Unmarshal(manifestRaw, &b); err != nil {
			report.addFailure("manifest", "content_mismatch", "", "", fmt.Sprintf("invalid manifest JSON: %v", err))
		} else {
			localBundle = &b
			report.ManifestPresent = true
			report.ManifestSeq = b.Sequence
			report.ManifestVersion = b.CoreVersion
			report.MinCompatSeq = b.MinCompatibleSeq
			report.SignatureCount = len(b.RootSignatures)
			report.ManifestSigned = len(b.RootSignatures) > 0

			verifyManifestMetadata(&b, opts, ver, report, platformIdx, mode)

			if trust != nil {
				if err := updater.VerifyFallbackBundle(&b, trust, minSeq, now); err != nil {
					if mode == releaseVerifyModePending && len(b.RootSignatures) == 0 {
						report.PendingItems = append(report.PendingItems, "manifest has no root signatures yet (pending offline signing)")
					} else {
						cat := "signature_invalid"
						if errors.Is(err, updater.ErrFallbackDowngrade) {
							cat = "sequence_mismatch"
						}
						report.addFailure("manifest", cat, "", "", err.Error())
					}
				}
			} else if mode == releaseVerifyModePending && len(b.RootSignatures) == 0 {
				report.PendingItems = append(report.PendingItems, "manifest has no root signatures yet (pending offline signing)")
			}
		}
	}

	// Mark platform OK flags when no error occurred on that platform.
	for i := range report.Platforms {
		pr := &report.Platforms[i]
		if pr.ErrorCategory != "" || !pr.ChecksumOK || pr.BinarySHA256 == "" {
			pr.OK = false
			continue
		}
		if localBundle != nil {
			pr.OK = pr.ManifestMatched
		} else if mode == releaseVerifyModePending {
			pr.OK = true
		}
	}

	// Step 3: Verify configured mirrors (manifest + chunk download & reassembly).
	if len(opts.Mirrors) > 0 {
		hc := newReleaseVerifyHTTPClient(opts.HTTPClient, opts.AllowInsecureLoopback)
		for _, rawMirror := range opts.Mirrors {
			rawMirror = strings.TrimSpace(rawMirror)
			if rawMirror == "" {
				continue
			}
			mr := verifyMirror(ctx, hc, rawMirror, opts, trust, ver, minSeq, now, localBundle, report)
			report.Mirrors = append(report.Mirrors, mr)
		}
	}

	return report, finalizeReport(report)
}

func verifyManifestMetadata(
	b *updater.FallbackBundle,
	opts ReleaseVerifyOptions,
	expectedVer string,
	report *ReleaseVerifyReport,
	platformIdx map[string]int,
	mode string,
) {
	if b.Schema != updater.FallbackSchemaV2 {
		report.addFailure("manifest", "content_mismatch", "", "", fmt.Sprintf("expected schema %q, got %q", updater.FallbackSchemaV2, b.Schema))
	}
	if b.CoreVersion != expectedVer {
		report.addFailure("manifest", "version_mismatch", "", "", fmt.Sprintf("manifest core_version %q != expected %q", b.CoreVersion, expectedVer))
	}
	if opts.Sequence > 0 && b.Sequence != opts.Sequence {
		report.addFailure("manifest", "sequence_mismatch", "", "", fmt.Sprintf("manifest sequence %d != expected %d", b.Sequence, opts.Sequence))
	}
	if b.MinCompatibleSeq > b.Sequence {
		report.addFailure("manifest", "sequence_mismatch", "", "", fmt.Sprintf("min_compatible_seq %d > sequence %d", b.MinCompatibleSeq, b.Sequence))
	}
	if opts.PrevSequence > 0 {
		if opts.AllowSameSeq {
			if b.Sequence < opts.PrevSequence {
				report.addFailure("manifest", "sequence_mismatch", "", "", fmt.Sprintf("sequence %d < prev-seq %d", b.Sequence, opts.PrevSequence))
			}
		} else if b.Sequence <= opts.PrevSequence {
			report.addFailure("manifest", "sequence_mismatch", "", "", fmt.Sprintf("new release sequence %d must be > prev-seq %d", b.Sequence, opts.PrevSequence))
		}
	}

	expectedSet := map[string]bool{}
	for _, spec := range expectedReleaseTargets {
		expectedSet[spec.Target] = true
		art, ok := b.Artifacts[spec.Target]
		pr := &report.Platforms[platformIdx[spec.Target]]
		if !ok {
			pr.ErrorCategory = "missing_artifact"
			pr.Error = "platform missing from manifest artifacts"
			report.addFailure("manifest", "missing_artifact", spec.Target, "", "missing in manifest artifacts")
			continue
		}
		if pr.BinarySHA256 == "" {
			continue
		}
		wantSHA := strings.ToLower(strings.TrimSpace(art.SHA256))
		if art.Size != pr.BinarySize || wantSHA != pr.BinarySHA256 {
			pr.ErrorCategory = "content_mismatch"
			pr.Error = fmt.Sprintf("manifest artifact mismatch: manifest(size=%d sha=%s) != extracted(size=%d sha=%s)", art.Size, wantSHA, pr.BinarySize, pr.BinarySHA256)
			report.addFailure("manifest", "content_mismatch", spec.Target, "", pr.Error)
			continue
		}
		pr.ManifestMatched = true
	}
	for target := range b.Artifacts {
		if !expectedSet[target] {
			report.addFailure("manifest", "unexpected_artifact", target, "", "unexpected platform in manifest artifacts")
		}
	}
	if mode == releaseVerifyModePending && b.ExpiresAtUnix <= b.IssuedAtUnix {
		report.addFailure("manifest", "content_mismatch", "", "", "invalid validity window in manifest")
	}
}

func verifyMirror(
	ctx context.Context,
	hc *http.Client,
	rawMirror string,
	opts ReleaseVerifyOptions,
	trust *identity.TrustStore,
	expectedVer string,
	minSeq uint64,
	now time.Time,
	localBundle *updater.FallbackBundle,
	report *ReleaseVerifyReport,
) ReleaseMirrorReport {
	manifestURL, casBaseURL, err := normalizeMirrorURLs(rawMirror, opts.AllowInsecureLoopback)
	mr := ReleaseMirrorReport{
		MirrorURL:   rawMirror,
		ManifestURL: manifestURL,
		CASBaseURL:  casBaseURL,
	}
	if err != nil {
		mr.ErrorCategory = "invalid_input"
		mr.Error = err.Error()
		report.addFailure("mirror", mr.ErrorCategory, "", rawMirror, mr.Error)
		return mr
	}

	raw, status, fetchErr := httpGetLimited(ctx, hc, manifestURL, maxReleaseManifestBytes)
	if fetchErr != nil {
		mr.ErrorCategory = "network_unreachable"
		mr.Error = fetchErr.Error()
		report.addFailure("mirror", mr.ErrorCategory, "", rawMirror, mr.Error)
		return mr
	}
	if status == http.StatusNotFound {
		mr.ErrorCategory = "manifest_missing"
		mr.Error = fmt.Sprintf("HTTP 404 for %s", manifestURL)
		report.addFailure("mirror", mr.ErrorCategory, "", rawMirror, mr.Error)
		return mr
	}
	if status != http.StatusOK {
		mr.ErrorCategory = "network_unreachable"
		mr.Error = fmt.Sprintf("HTTP %d for %s", status, manifestURL)
		report.addFailure("mirror", mr.ErrorCategory, "", rawMirror, mr.Error)
		return mr
	}

	var mb updater.FallbackBundle
	if err := json.Unmarshal(raw, &mb); err != nil {
		mr.ErrorCategory = "content_mismatch"
		mr.Error = fmt.Sprintf("invalid mirror manifest JSON: %v", err)
		report.addFailure("mirror", mr.ErrorCategory, "", rawMirror, mr.Error)
		return mr
	}
	mr.CoreVersion = mb.CoreVersion
	mr.Sequence = mb.Sequence

	if trust != nil {
		if err := updater.VerifyFallbackBundle(&mb, trust, minSeq, now); err != nil {
			cat := "signature_invalid"
			if errors.Is(err, updater.ErrFallbackDowngrade) {
				cat = "sequence_mismatch"
			}
			mr.ErrorCategory = cat
			mr.Error = err.Error()
			report.addFailure("mirror", cat, "", rawMirror, err.Error())
			return mr
		}
		mr.SignatureOK = true
	}

	if mb.CoreVersion != expectedVer {
		mr.ErrorCategory = "version_mismatch"
		mr.Error = fmt.Sprintf("mirror version %q != expected %q", mb.CoreVersion, expectedVer)
		report.addFailure("mirror", mr.ErrorCategory, "", rawMirror, mr.Error)
		return mr
	}
	if opts.Sequence > 0 && mb.Sequence != opts.Sequence {
		mr.ErrorCategory = "sequence_mismatch"
		mr.Error = fmt.Sprintf("mirror sequence %d != expected %d", mb.Sequence, opts.Sequence)
		report.addFailure("mirror", mr.ErrorCategory, "", rawMirror, mr.Error)
		return mr
	}

	if localBundle != nil {
		if mb.Sequence != localBundle.Sequence || mb.CoreVersion != localBundle.CoreVersion || !artifactsEqual(mb.Artifacts, localBundle.Artifacts) {
			mr.ErrorCategory = "content_mismatch"
			mr.Error = "mirror manifest differs from local release manifest"
			report.addFailure("mirror", mr.ErrorCategory, "", rawMirror, mr.Error)
			return mr
		}
		mr.ManifestMatch = true
	}

	allOK := true
	for _, spec := range expectedReleaseTargets {
		mp := ReleaseMirrorPlatformReport{Target: spec.Target}
		art, ok := mb.Artifacts[spec.Target]
		if !ok {
			mp.ErrorCategory = "missing_artifact"
			mp.Error = "platform missing from mirror manifest"
			allOK = false
			report.addFailure("mirror_chunks", mp.ErrorCategory, spec.Target, rawMirror, mp.Error)
			mr.Platforms = append(mr.Platforms, mp)
			continue
		}
		mp.ChunksExpected = len(art.ChunkHashes)
		if len(art.ChunkHashes) == 0 {
			mp.ErrorCategory = "content_mismatch"
			mp.Error = "manifest has no chunk_hashes for platform"
			allOK = false
			report.addFailure("mirror_chunks", mp.ErrorCategory, spec.Target, rawMirror, mp.Error)
			mr.Platforms = append(mr.Platforms, mp)
			continue
		}

		fullHash := sha256.New()
		var total uint64
		chunkFailed := false
		for _, ch := range art.ChunkHashes {
			ch = strings.ToLower(strings.TrimSpace(ch))
			if !updater.ValidChunkHash(ch) {
				mp.ErrorCategory = "content_mismatch"
				mp.Error = fmt.Sprintf("invalid chunk hash %q", ch)
				chunkFailed = true
				break
			}
			chunk, cCat, cErr := fetchAndVerifyMirrorChunk(ctx, hc, casBaseURL, ch)
			if cErr != nil {
				mp.ErrorCategory = cCat
				mp.Error = fmt.Sprintf("chunk %s: %v", ch[:12], cErr)
				chunkFailed = true
				break
			}
			if total+uint64(len(chunk)) > maxReleaseBinaryBytes {
				mp.ErrorCategory = "content_mismatch"
				mp.Error = "assembled binary exceeds 256 MiB"
				chunkFailed = true
				break
			}
			_, _ = fullHash.Write(chunk)
			total += uint64(len(chunk))
			mp.ChunksVerified++
		}
		if chunkFailed {
			allOK = false
			report.addFailure("mirror_chunks", mp.ErrorCategory, spec.Target, rawMirror, mp.Error)
			mr.Platforms = append(mr.Platforms, mp)
			continue
		}
		gotSHA := hex.EncodeToString(fullHash.Sum(nil))
		mp.AssembledSize = total
		mp.AssembledSHA256 = gotSHA
		if total != art.Size || gotSHA != strings.ToLower(strings.TrimSpace(art.SHA256)) {
			mp.ErrorCategory = "content_mismatch"
			mp.Error = fmt.Sprintf("assembled binary mismatch: got(size=%d sha=%s) want(size=%d sha=%s)", total, gotSHA, art.Size, art.SHA256)
			allOK = false
			report.addFailure("mirror_chunks", mp.ErrorCategory, spec.Target, rawMirror, mp.Error)
		} else {
			mp.OK = true
		}
		mr.Platforms = append(mr.Platforms, mp)
	}
	mr.OK = allOK && (trust == nil || mr.SignatureOK) && (localBundle == nil || mr.ManifestMatch)
	if !mr.OK && mr.ErrorCategory == "" {
		mr.ErrorCategory = "mirror_chunk_failed"
		mr.Error = "one or more platform chunks failed verification"
	}
	return mr
}

func fetchAndVerifyMirrorChunk(ctx context.Context, hc *http.Client, casBaseURL, wantHash string) ([]byte, string, error) {
	// Prefer .gz chunk.
	gzURL := strings.TrimRight(casBaseURL, "/") + "/" + wantHash + ".gz"
	gzRaw, status, err := httpGetLimited(ctx, hc, gzURL, maxReleaseChunkBytes)
	if err == nil && status == http.StatusOK {
		gr, gErr := gzip.NewReader(bytes.NewReader(gzRaw))
		if gErr != nil {
			return nil, "content_mismatch", fmt.Errorf("invalid gzip chunk: %w", gErr)
		}
		plain, rErr := io.ReadAll(io.LimitReader(gr, maxReleaseChunkBytes+1))
		cErr := gr.Close()
		if rErr != nil || cErr != nil || len(plain) > maxReleaseChunkBytes {
			return nil, "content_mismatch", errors.New("failed decompressing gzip chunk")
		}
		sum := sha256.Sum256(plain)
		if hex.EncodeToString(sum[:]) != wantHash {
			return nil, "content_mismatch", errors.New("decompressed chunk sha256 mismatch")
		}
		return plain, "", nil
	}

	rawURL := strings.TrimRight(casBaseURL, "/") + "/" + wantHash
	raw, rawStatus, rawErr := httpGetLimited(ctx, hc, rawURL, maxReleaseChunkBytes)
	if rawErr != nil {
		return nil, "network_unreachable", rawErr
	}
	if rawStatus != http.StatusOK {
		return nil, "mirror_chunk_failed", fmt.Errorf("HTTP %d (gz HTTP %d)", rawStatus, status)
	}
	sum := sha256.Sum256(raw)
	if hex.EncodeToString(sum[:]) != wantHash {
		return nil, "content_mismatch", errors.New("chunk sha256 mismatch")
	}
	return raw, "", nil
}

func normalizeMirrorURLs(raw string, allowLoopback bool) (manifestURL, casBaseURL string, err error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Hostname() == "" || u.User != nil || u.Fragment != "" {
		return "", "", fmt.Errorf("invalid mirror URL %q", raw)
	}
	if u.Scheme != "https" {
		if !allowLoopback || u.Scheme != "http" || !isLoopbackHost(u.Hostname()) {
			return "", "", fmt.Errorf("mirror URL %q must use HTTPS", raw)
		}
	}
	if strings.HasSuffix(u.Path, ".json") {
		manifestURL = u.String()
		base := *u
		base.Path = path.Join(path.Dir(u.Path), "cas")
		base.RawQuery = ""
		casBaseURL = base.String()
		return manifestURL, casBaseURL, nil
	}
	trimmed := strings.TrimRight(u.String(), "/")
	return trimmed + "/official-fallback-v2.json", trimmed + "/cas", nil
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func newReleaseVerifyHTTPClient(hc *http.Client, allowLoopback bool) *http.Client {
	if hc == nil {
		hc = &http.Client{Timeout: 20 * time.Second}
	}
	res := *hc
	orig := hc.CheckRedirect
	res.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if req.URL.Scheme != "https" && (!allowLoopback || req.URL.Scheme != "http" || !isLoopbackHost(req.URL.Hostname())) {
			return errors.New("refusing redirect to non-HTTPS URL")
		}
		if len(via) >= 10 {
			return errors.New("too many redirects")
		}
		if orig != nil {
			return orig(req, via)
		}
		return nil
	}
	return &res
}

func httpGetLimited(ctx context.Context, hc *http.Client, targetURL string, limit int64) ([]byte, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, 0, err
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, resp.StatusCode, nil
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, resp.StatusCode, err
	}
	if int64(len(data)) > limit {
		return nil, resp.StatusCode, fmt.Errorf("response exceeds %d bytes", limit)
	}
	return data, resp.StatusCode, nil
}

func parseSHA256Sums(p string) (map[string]string, error) {
	raw, err := os.ReadFile(p)
	if err != nil {
		return nil, err
	}
	sums := map[string]string{}
	lines := strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n")
	for i, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 2 {
			return nil, fmt.Errorf("line %d: malformed entry %q", i+1, line)
		}
		sum := strings.ToLower(fields[0])
		if !updater.ValidChunkHash(sum) {
			return nil, fmt.Errorf("line %d: invalid sha256 %q", i+1, fields[0])
		}
		name := strings.TrimPrefix(strings.TrimPrefix(fields[1], "*"), "./")
		if name == "" || strings.ContainsAny(name, `/\`) {
			return nil, fmt.Errorf("line %d: invalid filename %q", i+1, fields[1])
		}
		if _, dup := sums[name]; dup {
			return nil, fmt.Errorf("line %d: duplicate entry %q", i+1, name)
		}
		sums[name] = sum
	}
	if len(sums) == 0 {
		return nil, errors.New("SHA256SUMS is empty")
	}
	return sums, nil
}

func hashFileSHA256(p string) (uint64, string, error) {
	f, err := os.Open(p)
	if err != nil {
		return 0, "", err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return 0, "", err
	}
	return uint64(n), hex.EncodeToString(h.Sum(nil)), nil
}

func extractAndHashBinary(archivePath string, spec releaseTargetSpec, outPath string) (uint64, string, error) {
	switch spec.Format {
	case "zip":
		return extractFromZip(archivePath, spec.BinaryName, outPath)
	case "tar.gz":
		return extractFromTarGz(archivePath, spec.BinaryName, outPath)
	default:
		return 0, "", fmt.Errorf("unsupported archive format %q", spec.Format)
	}
}

func extractFromZip(archivePath, wantName, outPath string) (uint64, string, error) {
	zr, err := zip.OpenReader(archivePath)
	if err != nil {
		return 0, "", fmt.Errorf("open zip: %w", err)
	}
	defer zr.Close()

	var match *zip.File
	for _, f := range zr.File {
		clean := path.Clean(strings.ReplaceAll(f.Name, "\\", "/"))
		if strings.HasPrefix(clean, "/") || strings.HasPrefix(clean, "..") {
			return 0, "", fmt.Errorf("unsafe zip entry path %q", f.Name)
		}
		if clean == wantName {
			if match != nil {
				return 0, "", fmt.Errorf("duplicate %q in zip", wantName)
			}
			if !f.Mode().IsRegular() {
				return 0, "", fmt.Errorf("%q is not a regular file in zip", wantName)
			}
			match = f
		}
	}
	if match == nil {
		return 0, "", fmt.Errorf("%q not found in zip", wantName)
	}
	rc, err := match.Open()
	if err != nil {
		return 0, "", err
	}
	defer rc.Close()
	return copyAndHashLimited(rc, outPath, maxReleaseBinaryBytes)
}

func extractFromTarGz(archivePath, wantName, outPath string) (uint64, string, error) {
	f, err := os.Open(archivePath)
	if err != nil {
		return 0, "", err
	}
	defer f.Close()
	gr, err := gzip.NewReader(f)
	if err != nil {
		return 0, "", fmt.Errorf("open gzip: %w", err)
	}
	defer gr.Close()

	tr := tar.NewReader(gr)
	found := false
	var size uint64
	var sha string
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return 0, "", fmt.Errorf("read tar: %w", err)
		}
		clean := path.Clean(strings.TrimPrefix(strings.ReplaceAll(hdr.Name, "\\", "/"), "./"))
		if strings.HasPrefix(clean, "/") || strings.HasPrefix(clean, "..") {
			return 0, "", fmt.Errorf("unsafe tar entry path %q", hdr.Name)
		}
		if clean == wantName {
			if found {
				return 0, "", fmt.Errorf("duplicate %q in tar.gz", wantName)
			}
			if hdr.Typeflag != tar.TypeReg {
				return 0, "", fmt.Errorf("%q is not a regular file in tar.gz", wantName)
			}
			size, sha, err = copyAndHashLimited(tr, outPath, maxReleaseBinaryBytes)
			if err != nil {
				return 0, "", err
			}
			found = true
		}
	}
	if !found {
		return 0, "", fmt.Errorf("%q not found in tar.gz", wantName)
	}
	return size, sha, nil
}

func copyAndHashLimited(src io.Reader, outPath string, limit int64) (uint64, string, error) {
	out, err := os.OpenFile(outPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return 0, "", err
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(out, h), io.LimitReader(src, limit+1))
	cErr := out.Close()
	if err != nil {
		return 0, "", err
	}
	if cErr != nil {
		return 0, "", cErr
	}
	if n <= 0 || n > limit {
		return 0, "", fmt.Errorf("extracted binary size %d out of range (1..%d)", n, limit)
	}
	return uint64(n), hex.EncodeToString(h.Sum(nil)), nil
}

func artifactsEqual(a, b map[string]updater.FallbackArtifact) bool {
	if len(a) != len(b) {
		return false
	}
	for k, va := range a {
		vb, ok := b[k]
		if !ok {
			return false
		}
		if va.Size != vb.Size || strings.ToLower(va.SHA256) != strings.ToLower(vb.SHA256) {
			return false
		}
		if len(va.ChunkHashes) != len(vb.ChunkHashes) {
			return false
		}
		for i := range va.ChunkHashes {
			if strings.ToLower(va.ChunkHashes[i]) != strings.ToLower(vb.ChunkHashes[i]) {
				return false
			}
		}
	}
	return true
}

func finalizeReport(r *ReleaseVerifyReport) error {
	r.OK = len(r.Failures) == 0
	if r.OK {
		return nil
	}
	cats := map[string]bool{}
	for _, f := range r.Failures {
		cats[f.Category] = true
	}
	names := make([]string, 0, len(cats))
	for c := range cats {
		names = append(names, c)
	}
	sort.Strings(names)
	return fmt.Errorf("release verification failed (%d issues: %s)", len(r.Failures), strings.Join(names, ", "))
}

func printReleaseVerifyReport(w io.Writer, r *ReleaseVerifyReport) {
	status := "OK"
	if !r.OK {
		status = "FAIL"
	}
	fmt.Fprintf(w, "[%s] release verify mode=%s tag=%s version=%s\n", status, r.Mode, r.Tag, r.ExpectedVersion)
	if r.ManifestPresent {
		fmt.Fprintf(w, "manifest: seq=%d version=%s min_compat=%d sigs=%d signed=%v\n",
			r.ManifestSeq, r.ManifestVersion, r.MinCompatSeq, r.SignatureCount, r.ManifestSigned)
	} else {
		fmt.Fprintf(w, "manifest: missing (%s)\n", r.ManifestPath)
	}
	for _, p := range r.PendingItems {
		fmt.Fprintf(w, "pending: %s\n", p)
	}
	for _, p := range r.Platforms {
		state := "OK"
		if !p.OK {
			state = "FAIL"
		}
		fmt.Fprintf(w, "  platform %-14s [%s] checksum=%v manifest=%v bin=%dB %s",
			p.Target, state, p.ChecksumOK, p.ManifestMatched, p.BinarySize, shortHash(p.BinarySHA256))
		if p.ErrorCategory != "" {
			fmt.Fprintf(w, " (%s: %s)", p.ErrorCategory, p.Error)
		}
		fmt.Fprintln(w)
	}
	for _, m := range r.Mirrors {
		state := "OK"
		if !m.OK {
			state = "FAIL"
		}
		fmt.Fprintf(w, "  mirror %s [%s] sig=%v match=%v seq=%d ver=%s",
			m.MirrorURL, state, m.SignatureOK, m.ManifestMatch, m.Sequence, m.CoreVersion)
		if m.ErrorCategory != "" {
			fmt.Fprintf(w, " (%s: %s)", m.ErrorCategory, m.Error)
		}
		fmt.Fprintln(w)
		for _, mp := range m.Platforms {
			ps := "OK"
			if !mp.OK {
				ps = "FAIL"
			}
			fmt.Fprintf(w, "    %-14s [%s] chunks=%d/%d", mp.Target, ps, mp.ChunksVerified, mp.ChunksExpected)
			if mp.ErrorCategory != "" {
				fmt.Fprintf(w, " (%s: %s)", mp.ErrorCategory, mp.Error)
			}
			fmt.Fprintln(w)
		}
	}
	for _, f := range r.Failures {
		fmt.Fprintf(w, "  FAIL [%s/%s]", f.Step, f.Category)
		if f.Target != "" {
			fmt.Fprintf(w, " target=%s", f.Target)
		}
		if f.Mirror != "" {
			fmt.Fprintf(w, " mirror=%s", f.Mirror)
		}
		fmt.Fprintf(w, ": %s\n", f.Message)
	}
}

func shortHash(h string) string {
	if len(h) > 12 {
		return h[:12]
	}
	return h
}
