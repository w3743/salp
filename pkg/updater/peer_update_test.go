package updater

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/w3743/salp/pkg/identity"
)

func newTestRootTrust(t *testing.T) (*identity.TrustStore, []ed25519.PrivateKey) {
	t.Helper()
	trust := identity.NewTrustStore()
	keys := make([]ed25519.PrivateKey, 0, 3)
	for range 3 {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		if err := trust.AddRoot(pub); err != nil {
			t.Fatal(err)
		}
		keys = append(keys, priv)
	}
	return trust, keys
}

func startPeerTCPServer(t *testing.T, srv *PeerUpdateServer) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { _ = srv.ServeConn(conn) }()
		}
	}()
	return ln.Addr().String()
}

func dialPeerSource(label, addr string) PeerUpdateSource {
	return NewConnPeerUpdateSource(label, func(ctx context.Context) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", addr)
	})
}

func TestPeerUpdateDaisyChainAndSecurity(t *testing.T) {
	target := runtime.GOOS + "/" + runtime.GOARCH
	if !FallbackTargetSupported(target) {
		t.Skip("outside release matrix")
	}
	trust, keys := newTestRootTrust(t)
	now := time.Now().UTC()

	// Build a multi-chunk release binary (>2 chunks of 32 bytes? Use 256 KiB chunks so SplitArtifact yields 3 chunks).
	binary := make([]byte, 512*1024+123)
	if _, err := rand.Read(binary); err != nil {
		t.Fatal(err)
	}
	fullSum := sha256.Sum256(binary)
	fullHash := hex.EncodeToString(fullSum[:])

	chunkSize := 256 * 1024
	chunksA, err := OpenChunkStore(t.TempDir(), 4<<20)
	if err != nil {
		t.Fatal(err)
	}
	var chunkHashes []string
	for off := 0; off < len(binary); off += chunkSize {
		end := min(off+chunkSize, len(binary))
		h, err := chunksA.Put(binary[off:end])
		if err != nil {
			t.Fatal(err)
		}
		chunkHashes = append(chunkHashes, h)
	}
	if len(chunkHashes) < 3 {
		t.Fatalf("expected >= 3 chunks, got %d", len(chunkHashes))
	}

	bundle := &FallbackBundle{
		Schema:        FallbackSchemaV2,
		CoreVersion:   "0.0.8",
		Sequence:      8,
		IssuedAtUnix:  now.Unix(),
		ExpiresAtUnix: now.Add(time.Hour).Unix(),
		Artifacts: map[string]FallbackArtifact{
			target: {
				SHA256:      fullHash,
				Size:        uint64(len(binary)),
				ChunkHashes: chunkHashes,
				WebSeeds:    []string{"https://offline.invalid/cas"},
			},
		},
	}
	if err := SignFallbackBundle(bundle, keys[:2]...); err != nil {
		t.Fatal(err)
	}

	stageA := t.TempDir()
	if err := SaveVerifiedManifest(stageA, bundle); err != nil {
		t.Fatal(err)
	}
	addrA := startPeerTCPServer(t, &PeerUpdateServer{
		StageDir: stageA,
		Chunks:   chunksA,
		Trust:    trust,
		NowFn:    func() time.Time { return now },
	})

	// Node B has NO public mirrors — pulls solely from Node A.
	stageB := t.TempDir()
	chunksB, err := OpenChunkStore(t.TempDir(), 4<<20)
	if err != nil {
		t.Fatal(err)
	}
	clientB := &FallbackClient{
		Trust:      trust,
		StageDir:   stageB,
		ChunkStore: chunksB,
		NowFn:      func() time.Time { return now },
		PeerSources: func() []PeerUpdateSource {
			return []PeerUpdateSource{dialPeerSource("node-a", addrA)}
		},
	}
	resB, err := clientB.StartupStage(context.Background(), "v0.0.7", 7)
	if err != nil {
		t.Fatalf("node B StartupStage from node A failed: %v", err)
	}
	if resB == nil || resB.Action != FallbackActionArtifactStaged || resB.CoreVersion != "0.0.8" || resB.Sequence != 8 {
		t.Fatalf("unexpected node B result: %+v", resB)
	}
	if !strings.HasPrefix(resB.MirrorUsed, "peer:") {
		t.Fatalf("expected peer: MirrorUsed, got %q", resB.MirrorUsed)
	}
	gotB, err := os.ReadFile(resB.StagedPath)
	if err != nil || !bytes.Equal(gotB, binary) {
		t.Fatalf("node B staged binary mismatch (err=%v)", err)
	}

	// Node C pulls solely from Node B (daisy-chain propagation!).
	addrB := startPeerTCPServer(t, &PeerUpdateServer{
		StageDir: stageB,
		Chunks:   chunksB,
		Trust:    trust,
		NowFn:    func() time.Time { return now },
	})
	stageC := t.TempDir()
	chunksC, err := OpenChunkStore(t.TempDir(), 4<<20)
	if err != nil {
		t.Fatal(err)
	}
	clientC := &FallbackClient{
		Trust:      trust,
		StageDir:   stageC,
		ChunkStore: chunksC,
		NowFn:      func() time.Time { return now },
		PeerSources: func() []PeerUpdateSource {
			return []PeerUpdateSource{dialPeerSource("node-b", addrB)}
		},
	}
	resC, err := clientC.StartupStage(context.Background(), "v0.0.7", 7)
	if err != nil {
		t.Fatalf("node C StartupStage from node B failed: %v", err)
	}
	gotC, err := os.ReadFile(resC.StagedPath)
	if err != nil || !bytes.Equal(gotC, binary) {
		t.Fatalf("node C staged binary mismatch (err=%v)", err)
	}

	// Malicious peer serving tampered chunk bytes.
	tamperedSrv := func(t *testing.T) string {
		t.Helper()
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ln.Close() })
		manifestRaw, _ := json.Marshal(bundle)
		go func() {
			for {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				go func() {
					defer conn.Close()
					buf := make([]byte, 1024)
					n, err := conn.Read(buf)
					if err != nil {
						return
					}
					var req PeerUpdateRequest
					if json.Unmarshal(bytes.TrimSpace(buf[:n]), &req) != nil {
						return
					}
					if req.Op == "manifest" {
						_ = writePeerUpdateResp(conn, PeerUpdateResponse{OK: true, Size: int64(len(manifestRaw))}, manifestRaw)
						return
					}
					bad := []byte("tampered-payload")
					_ = writePeerUpdateResp(conn, PeerUpdateResponse{OK: true, Size: int64(len(bad))}, bad)
				}()
			}
		}()
		return ln.Addr().String()
	}(t)

	// Tampered peer alone must fail.
	clientBadOnly := &FallbackClient{
		Trust:      trust,
		StageDir:   t.TempDir(),
		ChunkStore: mustOpenChunks(t),
		NowFn:      func() time.Time { return now },
		PeerSources: func() []PeerUpdateSource {
			return []PeerUpdateSource{dialPeerSource("evil", tamperedSrv)}
		},
	}
	if _, err := clientBadOnly.StartupStage(context.Background(), "v0.0.7", 7); err == nil {
		t.Fatal("expected tampered peer alone to fail")
	}

	// Tampered peer followed by honest peer must succeed via fallback.
	clientFallback := &FallbackClient{
		Trust:      trust,
		StageDir:   t.TempDir(),
		ChunkStore: mustOpenChunks(t),
		NowFn:      func() time.Time { return now },
		PeerSources: func() []PeerUpdateSource {
			return []PeerUpdateSource{
				dialPeerSource("evil", tamperedSrv),
				dialPeerSource("honest", addrA),
			}
		},
	}
	resFB, err := clientFallback.StartupStage(context.Background(), "v0.0.7", 7)
	if err != nil {
		t.Fatalf("expected fallback to honest peer to succeed, got %v", err)
	}
	gotFB, err := os.ReadFile(resFB.StagedPath)
	if err != nil || !bytes.Equal(gotFB, binary) {
		t.Fatalf("fallback binary mismatch (err=%v)", err)
	}

	// Untrusted manifest (only 1 of 3 signatures) and downgrade manifest (seq=7) must be rejected.
	untrustedBundle := *bundle
	untrustedBundle.RootSignatures = nil
	if err := SignFallbackBundle(&untrustedBundle, keys[0]); err != nil {
		t.Fatal(err)
	}
	downgradeBundle := *bundle
	downgradeBundle.Sequence = 7
	downgradeBundle.RootSignatures = nil
	if err := SignFallbackBundle(&downgradeBundle, keys[:2]...); err != nil {
		t.Fatal(err)
	}
	badManifestSrv := func(b *FallbackBundle) string {
		raw, _ := json.Marshal(b)
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ln.Close() })
		go func() {
			for {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				go func() {
					defer conn.Close()
					buf := make([]byte, 1024)
					_, _ = conn.Read(buf)
					_ = writePeerUpdateResp(conn, PeerUpdateResponse{OK: true, Size: int64(len(raw))}, raw)
				}()
			}
		}()
		return ln.Addr().String()
	}

	clientUntrusted := &FallbackClient{
		Trust:      trust,
		StageDir:   t.TempDir(),
		ChunkStore: mustOpenChunks(t),
		NowFn:      func() time.Time { return now },
		PeerSources: func() []PeerUpdateSource {
			return []PeerUpdateSource{dialPeerSource("forged", badManifestSrv(&untrustedBundle))}
		},
	}
	if _, err := clientUntrusted.StartupStage(context.Background(), "v0.0.7", 7); err == nil {
		t.Fatal("expected forged 1-sig manifest to be rejected")
	}

	clientDowngrade := &FallbackClient{
		Trust:      trust,
		StageDir:   t.TempDir(),
		ChunkStore: mustOpenChunks(t),
		NowFn:      func() time.Time { return now },
		PeerSources: func() []PeerUpdateSource {
			return []PeerUpdateSource{dialPeerSource("downgrade", badManifestSrv(&downgradeBundle))}
		},
	}
	resDG, err := clientDowngrade.StartupStage(context.Background(), "v0.0.7", 7)
	if err != nil || resDG != nil {
		t.Fatalf("expected downgrade manifest (seq=7) to be ignored, got res=%+v err=%v", resDG, err)
	}
}

func mustOpenChunks(t *testing.T) *ChunkStore {
	t.Helper()
	cs, err := OpenChunkStore(t.TempDir(), 4<<20)
	if err != nil {
		t.Fatal(err)
	}
	return cs
}
