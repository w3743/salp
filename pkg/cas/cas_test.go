package cas

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/w3743/salp/pkg/routing"
)

type mockPeerTransport struct {
	mu          sync.Mutex
	peerBlocks  map[string]map[string][]byte
	corruptPeer string
	servedBy    map[string]int
}

func (m *mockPeerTransport) FetchBlockFromPeer(_ context.Context, peerID string, blockHash string) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if peerID == m.corruptPeer {
		return []byte("corrupted-malicious-payload"), nil
	}
	blks, ok := m.peerBlocks[peerID]
	if !ok {
		return nil, errors.New("peer offline")
	}
	raw, ok := blks[blockHash]
	if !ok {
		return nil, ErrBlockNotFound
	}
	m.servedBy[peerID]++
	return append([]byte(nil), raw...), nil
}

func (m *mockPeerTransport) AnnounceRootToPeer(context.Context, string, string) error {
	return nil
}

func TestSwarmOffloadsOntoIPv6EdgeRelaysEvictsCorruptPeerAndUsesWebSeedFallback(t *testing.T) {
	payload := make([]byte, 160*1024) // 10 chunks of 16 KiB
	if _, err := rand.Read(payload); err != nil {
		t.Fatal(err)
	}

	seedStore, err := OpenStore("", 16*1024)
	if err != nil {
		t.Fatal(err)
	}
	rootHash, chunks, err := seedStore.SplitAndStore(bytes.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	if len(chunks) != 10 {
		t.Fatalf("expected 10 chunks, got %d", len(chunks))
	}

	// Put first 9 chunks across 3 IPv6 EdgeRelay home terminals (leave chunk[9] ONLY on free HTTP WebSeed!)
	mt := &mockPeerTransport{
		peerBlocks:  map[string]map[string][]byte{},
		corruptPeer: "evil-edge",
		servedBy:    map[string]int{},
	}
	edgePeers := []string{"edge-v6-1", "edge-v6-2", "edge-v6-3"}
	for _, ep := range edgePeers {
		mt.peerBlocks[ep] = map[string][]byte{}
	}
	mt.peerBlocks["core-seed-1"] = map[string][]byte{}
	for i := 0; i < 9; i++ {
		blk, _ := seedStore.GetBlock(chunks[i])
		for _, ep := range edgePeers {
			mt.peerBlocks[ep][chunks[i]] = blk
		}
		mt.peerBlocks["core-seed-1"][chunks[i]] = blk
	}
	lastChunkBytes, _ := seedStore.GetBlock(chunks[9])

	// Free public hosting HTTP WebSeed (e.g. Cloudflare R2 / GitHub Pages) hosting chunk[9]
	webSeed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := strings.TrimPrefix(r.URL.Path, "/")
		if h == chunks[9] {
			_, _ = w.Write(lastChunkBytes)
			return
		}
		http.NotFound(w, r)
	}))
	defer webSeed.Close()

	dstStore, err := OpenStore(t.TempDir(), 16*1024)
	if err != nil {
		t.Fatal(err)
	}
	fetcher := NewSwarmFetcher(dstStore, mt, 6)
	fetcher.RegisterHolders(rootHash, []SwarmPeer{
		{PeerID: "core-seed-1", Role: routing.RoleCoreSeed, IsIPv6: true, LatencyMs: 5},
		{PeerID: "evil-edge", Role: routing.RoleEdgeRelay, IsIPv6: true, LatencyMs: 8},
		{PeerID: "edge-v6-1", Role: routing.RoleEdgeRelay, IsIPv6: true, LatencyMs: 15},
		{PeerID: "edge-v6-2", Role: routing.RoleEdgeRelay, IsIPv6: true, LatencyMs: 18},
		{PeerID: "edge-v6-3", Role: routing.RoleEdgeRelay, IsIPv6: true, LatencyMs: 20},
	})

	var out bytes.Buffer
	if err := fetcher.FetchSwarm(context.Background(), rootHash, chunks, []string{webSeed.URL}, &out); err != nil {
		t.Fatalf("FetchSwarm failed: %v", err)
	}
	if !bytes.Equal(out.Bytes(), payload) {
		t.Fatal("assembled swarm payload did not match original bytes")
	}

	st := fetcher.Stats()
	if st.CoreSeedBytes != 0 {
		t.Fatalf("expected 0 bytes pulled from CoreSeed when EdgeRelays hold chunks, got %d", st.CoreSeedBytes)
	}
	if st.EdgeTerminalByte != 9*16*1024 {
		t.Fatalf("expected 9 chunks (147456 B) offloaded to IPv6 EdgeRelay terminals, got %d", st.EdgeTerminalByte)
	}
	if st.WebSeedBytes != 16*1024 {
		t.Fatalf("expected missing 10th chunk (16384 B) repaired via free HTTP WebSeed, got %d", st.WebSeedBytes)
	}
}
