package drive

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"net"
	"testing"
)

func TestFetchFileFromPeerOnDemandAndRestart(t *testing.T) {
	dirA := t.TempDir()
	dirB := t.TempDir()

	peerA := NewService(nil)
	if err := peerA.ConfigureStore(dirA); err != nil {
		t.Fatalf("peerA ConfigureStore: %v", err)
	}
	const size3MiB = 3 << 20
	payload := make([]byte, size3MiB)
	if _, err := rand.Read(payload); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	wantSum := sha256.Sum256(payload)
	wantHash := hex.EncodeToString(wantSum[:])

	recA, err := peerA.StoreGroupFile("team-sync", "sync-3m.bin", payload, 1)
	if err != nil {
		t.Fatalf("peerA StoreGroupFile: %v", err)
	}

	peerB := NewService(nil)
	if err := peerB.ConfigureStore(dirB); err != nil {
		t.Fatalf("peerB ConfigureStore: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	srvConn, cliConn := net.Pipe()
	done := make(chan error, 1)
	go func() {
		done <- peerA.Serve(ctx, srvConn)
	}()
	defer func() {
		_ = cliConn.Close()
		cancel()
		<-done
	}()

	// First fetch downloads every chunk over the wire.
	gotRec, got1, fetched1, err := peerB.FetchFileFromPeer(cliConn, recA)
	if err != nil {
		t.Fatalf("first FetchFileFromPeer: %v", err)
	}
	if fetched1 != len(recA.ChunkHashes) {
		t.Fatalf("expected %d fetched chunks on first sync, got %d", len(recA.ChunkHashes), fetched1)
	}
	if !gotRec.LocalSaved || !bytes.Equal(got1, payload) {
		t.Fatalf("unexpected first fetch result: localSaved=%v len=%d", gotRec.LocalSaved, len(got1))
	}

	// Second fetch serves everything locally with 0 wire transfers.
	_, got2, fetched2, err := peerB.FetchFileFromPeer(cliConn, recA)
	if err != nil {
		t.Fatalf("second FetchFileFromPeer: %v", err)
	}
	if fetched2 != 0 || !bytes.Equal(got2, payload) {
		t.Fatalf("expected 0 fetched chunks on second sync, got %d", fetched2)
	}

	// Restart Peer B and verify ReadFile still matches SHA-256.
	restartedB := NewService(nil)
	if err := restartedB.ConfigureStore(dirB); err != nil {
		t.Fatalf("restartedB ConfigureStore: %v", err)
	}
	_, got3, err := restartedB.ReadFile(recA.FileID)
	if err != nil {
		t.Fatalf("restartedB ReadFile: %v", err)
	}
	gotSum := sha256.Sum256(got3)
	if hex.EncodeToString(gotSum[:]) != wantHash || !bytes.Equal(got3, payload) {
		t.Fatalf("restartedB hash mismatch: got %x want %s", gotSum, wantHash)
	}

	// Tampered expected SHA-256 must fail and must not be saved.
	tampered := recA
	tamperedSum := sha256.Sum256([]byte("tampered"))
	tamperedHash := hex.EncodeToString(tamperedSum[:])
	tampered.FileID = tamperedHash
	tampered.SHA256 = tamperedHash
	peerC := NewService(nil)
	if err := peerC.ConfigureStore(t.TempDir()); err != nil {
		t.Fatalf("peerC ConfigureStore: %v", err)
	}
	if _, _, _, err := peerC.FetchFileFromPeer(cliConn, tampered); err == nil {
		t.Fatal("expected tampered file hash to be rejected")
	}
	if len(peerC.ListFiles()) != 0 {
		t.Fatalf("expected tampered file not to be saved, got %+v", peerC.ListFiles())
	}
}
