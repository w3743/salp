package appctl

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/w3743/salp/pkg/updater"
)

type testReleaseFixture struct {
	releaseDir string
	mirrorDir  string
	pubB64     []string
	privs      []ed25519.PrivateKey
	bundle     updater.FallbackBundle
}

func makeTestReleaseFixture(t *testing.T, version string, seq uint64, sign bool) *testReleaseFixture {
	t.Helper()
	rootDir := t.TempDir()
	releaseDir := filepath.Join(rootDir, "release")
	buildDir := filepath.Join(rootDir, "build")
	mirrorDir := filepath.Join(rootDir, "mirror")
	if err := os.MkdirAll(releaseDir, 0o755); err != nil {
		t.Fatal(err)
	}

	var sumLines []string
	for _, spec := range expectedReleaseTargets {
		binContent := []byte(fmt.Sprintf("salp-binary-%s-%s-%d", spec.Target, version, seq))
		platDir := filepath.Join(buildDir, strings.ReplaceAll(spec.Target, "/", "-"))
		if err := os.MkdirAll(platDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(platDir, spec.BinaryName), binContent, 0o755); err != nil {
			t.Fatal(err)
		}
		archivePath := filepath.Join(releaseDir, spec.ArchiveName)
		writeTestArchive(t, archivePath, spec, binContent)
		_, aSHA, err := hashFileSHA256(archivePath)
		if err != nil {
			t.Fatal(err)
		}
		sumLines = append(sumLines, fmt.Sprintf("%s  %s", aSHA, spec.ArchiveName))
	}
	if err := os.WriteFile(filepath.Join(releaseDir, "SHA256SUMS"), []byte(strings.Join(sumLines, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	var pubB64 []string
	var privs []ed25519.PrivateKey
	for i := 0; i < 3; i++ {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		pubB64 = append(pubB64, base64.RawURLEncoding.EncodeToString(pub))
		privs = append(privs, priv)
	}

	if err := fallbackDevCommand([]string{
		"pack-mirror",
		"--build-dir=" + buildDir,
		"--version=" + version,
		"--seq=" + fmt.Sprint(seq),
		"--min-compat-seq=" + fmt.Sprint(seq),
		"--out-dir=" + mirrorDir,
		"--webseed=https://example.invalid/cas",
	}); err != nil {
		t.Fatalf("pack-mirror: %v", err)
	}

	manifestSrc := filepath.Join(mirrorDir, "official-fallback-v2.json")
	raw, err := os.ReadFile(manifestSrc)
	if err != nil {
		t.Fatal(err)
	}
	var b updater.FallbackBundle
	if err := json.Unmarshal(raw, &b); err != nil {
		t.Fatal(err)
	}
	if sign {
		if err := updater.SignFallbackBundle(&b, privs[0], privs[1]); err != nil {
			t.Fatal(err)
		}
		signed, err := json.MarshalIndent(b, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(manifestSrc, append(signed, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	data, err := os.ReadFile(manifestSrc)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(releaseDir, "official-fallback-v2.json"), data, 0o644); err != nil {
		t.Fatal(err)
	}

	return &testReleaseFixture{
		releaseDir: releaseDir,
		mirrorDir:  mirrorDir,
		pubB64:     pubB64,
		privs:      privs,
		bundle:     b,
	}
}

func writeTestArchive(t *testing.T, archivePath string, spec releaseTargetSpec, binContent []byte) {
	t.Helper()
	f, err := os.Create(archivePath)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	if spec.Format == "zip" {
		zw := zip.NewWriter(f)
		w, err := zw.Create(spec.BinaryName)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(binContent); err != nil {
			t.Fatal(err)
		}
		doc, err := zw.Create("AGENT_SKILL.md")
		if err != nil {
			t.Fatal(err)
		}
		_, _ = doc.Write([]byte("# doc\n"))
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
		return
	}

	gw := gzip.NewWriter(f)
	tw := tar.NewWriter(gw)
	if err := tw.WriteHeader(&tar.Header{Name: spec.BinaryName, Mode: 0o755, Size: int64(len(binContent)), Typeflag: tar.TypeReg}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(binContent); err != nil {
		t.Fatal(err)
	}
	doc := []byte("# doc\n")
	if err := tw.WriteHeader(&tar.Header{Name: "AGENT_SKILL.md", Mode: 0o644, Size: int64(len(doc)), Typeflag: tar.TypeReg}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(doc); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gw.Close(); err != nil {
		t.Fatal(err)
	}
}

func hasFailureCategory(r *ReleaseVerifyReport, cat string) bool {
	for _, f := range r.Failures {
		if f.Category == cat {
			return true
		}
	}
	return false
}

func TestVerifyReleaseFullOKAndMirrorChunks(t *testing.T) {
	fix := makeTestReleaseFixture(t, "0.0.13", 13, true)
	srv := httptest.NewServer(http.FileServer(http.Dir(fix.mirrorDir)))
	defer srv.Close()

	report, err := VerifyRelease(context.Background(), ReleaseVerifyOptions{
		Mode:                  "verify",
		Tag:                   "v0.0.13",
		Sequence:              13,
		PrevSequence:          12,
		ReleaseDir:            fix.releaseDir,
		Roots:                 fix.pubB64,
		Mirrors:               []string{srv.URL},
		AllowInsecureLoopback: true,
		Now:                   time.Unix(fix.bundle.IssuedAtUnix+10, 0),
	})
	if err != nil {
		t.Fatalf("expected OK, got err=%v report=%+v", err, report)
	}
	if !report.OK || len(report.Platforms) != 5 || len(report.Mirrors) != 1 || !report.Mirrors[0].OK {
		t.Fatalf("unexpected report: %+v", report)
	}

	// Re-verifying same sequence requires --allow-same-seq.
	repStrict, err := VerifyRelease(context.Background(), ReleaseVerifyOptions{
		Mode:         "verify",
		Tag:          "v0.0.13",
		Sequence:     13,
		PrevSequence: 13,
		ReleaseDir:   fix.releaseDir,
		Roots:        fix.pubB64,
		Now:          time.Unix(fix.bundle.IssuedAtUnix+10, 0),
	})
	if err == nil || !hasFailureCategory(repStrict, "sequence_mismatch") {
		t.Fatalf("expected sequence_mismatch for equal prev-seq, got err=%v failures=%+v", err, repStrict.Failures)
	}

	if _, err := VerifyRelease(context.Background(), ReleaseVerifyOptions{
		Mode:         "verify",
		Tag:          "v0.0.13",
		Sequence:     13,
		PrevSequence: 13,
		AllowSameSeq: true,
		ReleaseDir:   fix.releaseDir,
		Roots:        fix.pubB64,
		Now:          time.Unix(fix.bundle.IssuedAtUnix+10, 0),
	}); err != nil {
		t.Fatalf("expected allow-same-seq OK, got %v", err)
	}
}

func TestVerifyReleasePendingMode(t *testing.T) {
	fix := makeTestReleaseFixture(t, "0.0.13", 13, false)

	// Unsigned manifest in pending mode succeeds with pending_items.
	rep, err := VerifyRelease(context.Background(), ReleaseVerifyOptions{
		Mode:       "pending",
		Tag:        "v0.0.13",
		Sequence:   13,
		ReleaseDir: fix.releaseDir,
		Roots:      fix.pubB64,
		Now:        time.Unix(fix.bundle.IssuedAtUnix+10, 0),
	})
	if err != nil {
		t.Fatalf("expected pending unsigned OK, got err=%v failures=%+v", err, rep.Failures)
	}
	if len(rep.PendingItems) == 0 {
		t.Fatalf("expected pending_items to mention missing signatures")
	}

	// Missing manifest in pending mode passes; in verify mode fails with manifest_missing.
	if err := os.Remove(filepath.Join(fix.releaseDir, "official-fallback-v2.json")); err != nil {
		t.Fatal(err)
	}
	rep, err = VerifyRelease(context.Background(), ReleaseVerifyOptions{
		Mode:       "pending",
		Tag:        "v0.0.13",
		ReleaseDir: fix.releaseDir,
	})
	if err != nil || len(rep.PendingItems) == 0 {
		t.Fatalf("expected pending missing manifest OK with pending item, got err=%v rep=%+v", err, rep)
	}

	rep, err = VerifyRelease(context.Background(), ReleaseVerifyOptions{
		Mode:       "verify",
		Tag:        "v0.0.13",
		ReleaseDir: fix.releaseDir,
		Roots:      fix.pubB64,
	})
	if err == nil || !hasFailureCategory(rep, "manifest_missing") {
		t.Fatalf("expected manifest_missing in verify mode, got err=%v failures=%+v", err, rep.Failures)
	}
}

func TestVerifyReleaseRejectsTamperingAndWrongRoot(t *testing.T) {
	fix := makeTestReleaseFixture(t, "0.0.13", 13, true)

	// Wrong root public keys -> signature_invalid.
	otherPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rep, err := VerifyRelease(context.Background(), ReleaseVerifyOptions{
		Mode:       "verify",
		Tag:        "v0.0.13",
		Sequence:   13,
		ReleaseDir: fix.releaseDir,
		Roots:      []string{base64.RawURLEncoding.EncodeToString(otherPub)},
		Now:        time.Unix(fix.bundle.IssuedAtUnix+10, 0),
	})
	if err == nil || !hasFailureCategory(rep, "signature_invalid") {
		t.Fatalf("expected signature_invalid, got err=%v failures=%+v", err, rep.Failures)
	}

	// Version mismatch -> version_mismatch.
	rep, err = VerifyRelease(context.Background(), ReleaseVerifyOptions{
		Mode:       "verify",
		Tag:        "v0.0.14",
		ReleaseDir: fix.releaseDir,
		Roots:      fix.pubB64,
		Now:        time.Unix(fix.bundle.IssuedAtUnix+10, 0),
	})
	if err == nil || !hasFailureCategory(rep, "version_mismatch") {
		t.Fatalf("expected version_mismatch, got err=%v failures=%+v", err, rep.Failures)
	}

	// Tamper archive -> checksum_mismatch and invalid_archive/content_mismatch.
	winPath := filepath.Join(fix.releaseDir, "salp-windows-amd64.zip")
	if err := os.WriteFile(winPath, []byte("not-a-zip"), 0o644); err != nil {
		t.Fatal(err)
	}
	rep, err = VerifyRelease(context.Background(), ReleaseVerifyOptions{
		Mode:       "verify",
		Tag:        "v0.0.13",
		Sequence:   13,
		ReleaseDir: fix.releaseDir,
		Roots:      fix.pubB64,
		Now:        time.Unix(fix.bundle.IssuedAtUnix+10, 0),
	})
	if err == nil || !hasFailureCategory(rep, "checksum_mismatch") {
		t.Fatalf("expected checksum_mismatch, got err=%v failures=%+v", err, rep.Failures)
	}
}

func TestVerifyReleaseMirrorErrorClassification(t *testing.T) {
	fix := makeTestReleaseFixture(t, "0.0.13", 13, true)

	// 404 manifest -> manifest_missing.
	notFoundSrv := httptest.NewServer(http.NotFoundHandler())
	defer notFoundSrv.Close()
	rep, err := VerifyRelease(context.Background(), ReleaseVerifyOptions{
		Mode:                  "verify",
		Tag:                   "v0.0.13",
		Sequence:              13,
		ReleaseDir:            fix.releaseDir,
		Roots:                 fix.pubB64,
		Mirrors:               []string{notFoundSrv.URL},
		AllowInsecureLoopback: true,
		Now:                   time.Unix(fix.bundle.IssuedAtUnix+10, 0),
	})
	if err == nil || !hasFailureCategory(rep, "manifest_missing") {
		t.Fatalf("expected manifest_missing, got err=%v failures=%+v", err, rep.Failures)
	}

	// Corrupt .gz and raw chunk -> content_mismatch.
	chunkHash := fix.bundle.Artifacts["linux/amd64"].ChunkHashes[0]
	badBytes := []byte("corrupted-chunk-bytes")
	var gz bytes.Buffer
	gw := gzip.NewWriter(&gz)
	_, _ = gw.Write(badBytes)
	_ = gw.Close()
	if err := os.WriteFile(filepath.Join(fix.mirrorDir, "cas", chunkHash+".gz"), gz.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(fix.mirrorDir, "cas", chunkHash), badBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	badSrv := httptest.NewServer(http.FileServer(http.Dir(fix.mirrorDir)))
	defer badSrv.Close()
	rep, err = VerifyRelease(context.Background(), ReleaseVerifyOptions{
		Mode:                  "verify",
		Tag:                   "v0.0.13",
		Sequence:              13,
		ReleaseDir:            fix.releaseDir,
		Roots:                 fix.pubB64,
		Mirrors:               []string{badSrv.URL},
		AllowInsecureLoopback: true,
		Now:                   time.Unix(fix.bundle.IssuedAtUnix+10, 0),
	})
	if err == nil || !hasFailureCategory(rep, "content_mismatch") {
		t.Fatalf("expected content_mismatch for corrupted mirror chunk, got err=%v failures=%+v", err, rep.Failures)
	}

	// Delete chunk completely -> mirror_chunk_failed.
	_ = os.Remove(filepath.Join(fix.mirrorDir, "cas", chunkHash+".gz"))
	_ = os.Remove(filepath.Join(fix.mirrorDir, "cas", chunkHash))
	rep, err = VerifyRelease(context.Background(), ReleaseVerifyOptions{
		Mode:                  "verify",
		Tag:                   "v0.0.13",
		Sequence:              13,
		ReleaseDir:            fix.releaseDir,
		Roots:                 fix.pubB64,
		Mirrors:               []string{badSrv.URL},
		AllowInsecureLoopback: true,
		Now:                   time.Unix(fix.bundle.IssuedAtUnix+10, 0),
	})
	if err == nil || !hasFailureCategory(rep, "mirror_chunk_failed") {
		t.Fatalf("expected mirror_chunk_failed, got err=%v failures=%+v", err, rep.Failures)
	}
}

func TestVerifyReleaseRejectsMissingAndUnexpectedArchiveAndZipTraversal(t *testing.T) {
	fix := makeTestReleaseFixture(t, "0.0.13", 13, true)
	if err := os.Remove(filepath.Join(fix.releaseDir, "salp-darwin-arm64.tar.gz")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(fix.releaseDir, "salp-extra-os.tar.gz"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	rep, err := VerifyRelease(context.Background(), ReleaseVerifyOptions{
		Mode:       "verify",
		Tag:        "v0.0.13",
		Sequence:   13,
		ReleaseDir: fix.releaseDir,
		Roots:      fix.pubB64,
		Now:        time.Unix(fix.bundle.IssuedAtUnix+10, 0),
	})
	if err == nil || !hasFailureCategory(rep, "missing_artifact") || !hasFailureCategory(rep, "unexpected_artifact") {
		t.Fatalf("expected missing_artifact and unexpected_artifact, got err=%v failures=%+v", err, rep.Failures)
	}

	// Verify zip path traversal rejection.
	badZip := filepath.Join(t.TempDir(), "evil.zip")
	f, err := os.Create(badZip)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	w, err := zw.Create("../salp.exe")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.Write([]byte("evil"))
	_ = zw.Close()
	_ = f.Close()
	if _, _, err := extractFromZip(badZip, "salp.exe", filepath.Join(t.TempDir(), "out.exe")); err == nil {
		t.Fatalf("expected zip path traversal error")
	}
}

func TestVerifyReleaseCLISmoke(t *testing.T) {
	fix := makeTestReleaseFixture(t, "0.0.13", 13, true)
	args := []string{
		"verify-release",
		"--mode=verify",
		"--tag=v0.0.13",
		"--seq=13",
		"--release-dir=" + fix.releaseDir,
		"--json",
	}
	for _, r := range fix.pubB64 {
		args = append(args, "--root="+r)
	}
	if err := fallbackDevCommand(args); err != nil {
		t.Fatalf("verify-release CLI failed: %v", err)
	}

	// Confirm archive hash != binary hash in our sanity check helper.
	aSize, aSHA, _ := hashFileSHA256(filepath.Join(fix.releaseDir, "salp-linux-amd64.tar.gz"))
	want := fix.bundle.Artifacts["linux/amd64"]
	sum := sha256.Sum256([]byte("salp-binary-linux/amd64-0.0.13-13"))
	if aSHA == hex.EncodeToString(sum[:]) || aSize == want.Size {
		t.Fatalf("expected archive and binary hashes/sizes to differ")
	}
}
