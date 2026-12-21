package node

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/w3743/salp/pkg/updater"
)

func TestNodePeerUpdateOverPublicRosterTCP(t *testing.T) {
	target := runtime.GOOS + "/" + runtime.GOARCH
	if !updater.FallbackTargetSupported(target) {
		t.Skip("outside release matrix")
	}

	var pubKeys []string
	var privKeys []ed25519.PrivateKey
	for range 3 {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		pubKeys = append(pubKeys, base64.RawURLEncoding.EncodeToString(pub))
		privKeys = append(privKeys, priv)
	}

	nodeA, err := New(Config{
		DataDir:                t.TempDir(),
		Mode:                   "desktop",
		Role:                   "leaf",
		RunningVersion:         "v0.0.8",
		CoreSequence:           8,
		UpdateRootPublicKeys:   pubKeys,
		FallbackMirrors:        []string{"https://invalid.example/manifest.json"},
		DisableAutoApplyUpdate: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer nodeA.Close(context.Background())

	nodeB, err := New(Config{
		DataDir:                t.TempDir(),
		Mode:                   "desktop",
		Role:                   "leaf",
		RunningVersion:         "v0.0.7",
		CoreSequence:           7,
		UpdateRootPublicKeys:   pubKeys,
		FallbackMirrors:        nil,
		DisableAutoApplyUpdate: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer nodeB.Close(context.Background())

	fakeExe := filepath.Join(t.TempDir(), "salp.bin")
	if err := os.WriteFile(fakeExe, []byte("old-v0.0.7-binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	nodeB.executablePath = func() (string, error) { return fakeExe, nil }

	// Seed Node A with a signed v0.0.8 manifest + chunks.
	newBinary := []byte("new-salp-v0.0.8-payload-from-neighbor-" + strings.Repeat("Z", 1024))
	sum := sha256.Sum256(newBinary)
	digest := hex.EncodeToString(sum[:])
	chHash, err := nodeA.chunks.Put(newBinary)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	bundle := &updater.FallbackBundle{
		Schema:        updater.FallbackSchemaV2,
		CoreVersion:   "0.0.8",
		Sequence:      8,
		IssuedAtUnix:  now.Add(-time.Minute).Unix(),
		ExpiresAtUnix: now.Add(time.Hour).Unix(),
		Artifacts: map[string]updater.FallbackArtifact{
			target: {
				SHA256:      digest,
				Size:        uint64(len(newBinary)),
				ChunkHashes: []string{chHash},
				WebSeeds:    []string{"https://offline.invalid/cas"},
			},
		},
	}
	if err := updater.SignFallbackBundle(bundle, privKeys[:2]...); err != nil {
		t.Fatal(err)
	}
	if err := updater.SaveVerifiedManifest(nodeA.updateStageDir(), bundle); err != nil {
		t.Fatal(err)
	}

	// Serve Node A's publicRoster.handleConn (gossip + peer update multiplexed) on loopback TCP.
	nodeA.privateMu.Lock()
	nodeA.initPublicRosterLocked()
	rosterA := nodeA.publicRoster
	nodeA.privateMu.Unlock()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go rosterA.handleConn(conn)
		}
	}()

	// 1. Verify normal public-group gossip exchange still works on the same listener.
	nodeB.privateMu.Lock()
	nodeB.initPublicRosterLocked()
	rosterB := nodeB.publicRoster
	nodeB.privateMu.Unlock()
	var dialer net.Dialer
	if err := rosterB.exchangeWith(context.Background(), func(ctx context.Context, addr string) (net.Conn, error) {
		return dialer.DialContext(ctx, "tcp", ln.Addr().String())
	}, ln.Addr().String()); err != nil {
		t.Fatalf("public group gossip exchange failed: %v", err)
	}
	if got := rosterB.memberIDs(); len(got) < 2 {
		t.Fatalf("expected rosterB to learn nodeA via gossip, got %v", got)
	}

	// 2. Point Node B's startupUpdater at Node A's listener with NO public mirrors.
	nodeB.startupUpdater.Mirrors = nil
	nodeB.startupUpdater.PeerSources = func() []updater.PeerUpdateSource {
		return []updater.PeerUpdateSource{
			updater.NewConnPeerUpdateSource(ln.Addr().String(), func(ctx context.Context) (net.Conn, error) {
				return dialer.DialContext(ctx, "tcp", ln.Addr().String())
			}),
		}
	}

	st, err := nodeB.checkAndStageUpdate(context.Background())
	if err != nil {
		t.Fatalf("nodeB checkAndStageUpdate from neighbor failed: %v", err)
	}
	if st.StagedVersion != "0.0.8" || st.StagedSequence != 8 || !strings.HasPrefix(st.MirrorUsed, "peer:") {
		t.Fatalf("unexpected staged status: %+v", st)
	}

	applied, err := nodeB.applyStagedUpdate()
	if err != nil {
		t.Fatalf("nodeB applyStagedUpdate failed: %v", err)
	}
	if !applied.NeedsRestart || applied.AppliedVersion != "0.0.8" {
		t.Fatalf("unexpected applied status: %+v", applied)
	}
	gotExe, err := os.ReadFile(fakeExe)
	if err != nil || !bytes.Equal(gotExe, newBinary) {
		t.Fatalf("applied executable content mismatch (err=%v)", err)
	}
}
