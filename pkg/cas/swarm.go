package cas

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/w3743/salp/pkg/routing"
)

// PeerBlockTransport fetches a single block by hash from a remote peer and
// broadcasts local block availability announcements.
type PeerBlockTransport interface {
	FetchBlockFromPeer(ctx context.Context, peerID string, blockHash string) ([]byte, error)
	AnnounceRootToPeer(ctx context.Context, peerID string, rootHash string) error
}

// SwarmPeer describes a candidate seeder terminal and its network characteristics.
type SwarmPeer struct {
	PeerID    string
	Role      routing.NodeRole
	IsIPv6    bool
	LatencyMs uint32
}

// SwarmStats records how many bytes were offloaded onto terminals vs HTTP WebSeeds.
type SwarmStats struct {
	LocalCacheBytes  uint64 `json:"local_cache_bytes"`
	EdgeTerminalByte uint64 `json:"edge_terminal_bytes"`
	CoreSeedBytes    uint64 `json:"core_seed_bytes"`
	WebSeedBytes     uint64 `json:"web_seed_bytes"`
}

// SwarmFetcher coordinates multi-terminal concurrent IPv6 block downloads with
// automatic corrupt/slow peer eviction and optional HTTP WebSeed fallback.
type SwarmFetcher struct {
	store          *Store
	transport      PeerBlockTransport
	httpClient     *http.Client
	maxConcurrency int

	mu       sync.Mutex
	holders  map[string][]SwarmPeer // rootHash -> known seeder peers
	penalize map[string]int         // peerID -> failure count
	stats    SwarmStats
}

// NewSwarmFetcher builds a concurrent CAS swarm downloader (default 8 parallel workers).
func NewSwarmFetcher(store *Store, transport PeerBlockTransport, maxConcurrency int) *SwarmFetcher {
	if maxConcurrency <= 0 {
		maxConcurrency = 8
	}
	if maxConcurrency > 16 {
		maxConcurrency = 16
	}
	return &SwarmFetcher{
		store:          store,
		transport:      transport,
		httpClient:     &http.Client{Timeout: 8 * time.Second},
		maxConcurrency: maxConcurrency,
		holders:        make(map[string][]SwarmPeer),
		penalize:       make(map[string]int),
	}
}

// RegisterHolders records known seeder terminals for rootHash.
func (f *SwarmFetcher) RegisterHolders(rootHash string, peers []SwarmPeer) {
	rootHash = strings.ToLower(strings.TrimSpace(rootHash))
	f.mu.Lock()
	f.holders[rootHash] = append([]SwarmPeer(nil), peers...)
	f.mu.Unlock()
}

// AnnounceBlockHolders notifies neighboring EdgeRelay index peers that this node holds rootHash.
func (f *SwarmFetcher) AnnounceBlockHolders(ctx context.Context, rootHash string, neighborPeers []string) error {
	if f.transport == nil {
		return nil
	}
	var errs []error
	for _, p := range neighborPeers {
		if p == "" {
			continue
		}
		if err := f.transport.AnnounceRootToPeer(ctx, p, rootHash); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// Stats returns cumulative byte distribution across terminal swarm vs fallbacks.
func (f *SwarmFetcher) Stats() SwarmStats {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.stats
}

func (f *SwarmFetcher) rankedPeers(rootHash string) []SwarmPeer {
	f.mu.Lock()
	raw := append([]SwarmPeer(nil), f.holders[strings.ToLower(strings.TrimSpace(rootHash))]...)
	pen := make(map[string]int, len(f.penalize))
	for k, v := range f.penalize {
		pen[k] = v
	}
	f.mu.Unlock()

	// Evict peers with >= 2 corruption/timeout strikes; rank IPv6 EdgeRelay terminals
	// strictly ahead of IPv4 peers and CoreSeed fallback nodes.
	filtered := make([]SwarmPeer, 0, len(raw))
	for _, p := range raw {
		if p.PeerID == "" || pen[p.PeerID] >= 2 {
			continue
		}
		filtered = append(filtered, p)
	}
	sort.SliceStable(filtered, func(i, j int) bool {
		a, b := filtered[i], filtered[j]
		aCore := a.Role == routing.RoleCoreSeed || a.Role == routing.RoleRelay
		bCore := b.Role == routing.RoleCoreSeed || b.Role == routing.RoleRelay
		if aCore != bCore {
			return !aCore // EdgeRelay / terminal first, CoreSeed last!
		}
		if a.IsIPv6 != b.IsIPv6 {
			return a.IsIPv6
		}
		if pen[a.PeerID] != pen[b.PeerID] {
			return pen[a.PeerID] < pen[b.PeerID]
		}
		if a.LatencyMs != b.LatencyMs {
			return a.LatencyMs < b.LatencyMs
		}
		return a.PeerID < b.PeerID
	})
	return filtered
}

func (f *SwarmFetcher) recordStrike(peerID string) {
	f.mu.Lock()
	f.penalize[peerID]++
	f.mu.Unlock()
}

// FetchSwarm pulls all missing blocks for rootHash concurrently across ranked
// IPv6 EdgeRelay terminals (falling back to webSeedBaseURLs/<chunkHash> only for
// blocks no terminal can serve), verifies the assembled root SHA-256, and streams to w.
func (f *SwarmFetcher) FetchSwarm(
	ctx context.Context,
	rootHash string,
	chunkHashes []string,
	webSeedBaseURLs []string,
	w io.Writer,
) error {
	if f.store == nil {
		return errors.New("cas: nil store")
	}
	if len(chunkHashes) == 0 {
		return errors.New("cas: empty chunkHashes")
	}
	rootHash = strings.ToLower(strings.TrimSpace(rootHash))

	type job struct {
		idx  int
		hash string
	}
	jobs := make(chan job, len(chunkHashes))
	for i, h := range chunkHashes {
		h = strings.ToLower(strings.TrimSpace(h))
		if !ValidHash(h) {
			return fmt.Errorf("cas: invalid chunk hash at %d", i)
		}
		if sData, err := f.store.GetBlock(h); err == nil {
			f.mu.Lock()
			f.stats.LocalCacheBytes += uint64(len(sData))
			f.mu.Unlock()
			continue
		}
		jobs <- job{idx: i, hash: h}
	}
	close(jobs)

	workers := f.maxConcurrency
	if workers > len(chunkHashes) {
		workers = len(chunkHashes)
	}
	if workers < 1 {
		workers = 1
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	var wg sync.WaitGroup
	var firstErr error
	var errOnce sync.Once
	setErr := func(err error) {
		errOnce.Do(func() {
			firstErr = err
			cancel()
		})
	}

	for workerID := 0; workerID < workers; workerID++ {
		wg.Add(1)
		go func(wID int) {
			defer wg.Done()
			for j := range jobs {
				if ctx.Err() != nil {
					return
				}
				if err := f.fetchSingleBlock(ctx, rootHash, j.idx+wID, j.hash, webSeedBaseURLs); err != nil {
					setErr(err)
					return
				}
			}
		}(workerID)
	}
	wg.Wait()
	if firstErr != nil {
		return firstErr
	}

	// Stream verified blocks in exact order and check whole-artifact rootHash when provided.
	whole := sha256.New()
	for _, h := range chunkHashes {
		blk, err := f.store.GetBlock(h)
		if err != nil {
			return err
		}
		whole.Write(blk)
		if w != nil {
			if _, err := w.Write(blk); err != nil {
				return err
			}
		}
	}
	if rootHash != "" && hex.EncodeToString(whole.Sum(nil)) != rootHash {
		return fmt.Errorf("%w: assembled root digest mismatch (want %s)", ErrIntegrityMismatch, rootHash)
	}
	return nil
}

func (f *SwarmFetcher) fetchSingleBlock(ctx context.Context, rootHash string, shardHint int, blockHash string, webSeeds []string) error {
	peers := f.rankedPeers(rootHash)
	if f.transport != nil && len(peers) > 0 {
		// Striped start index across non-CoreSeed terminal pool so 8 workers spread load
		// evenly across multiple home IPv6 uplinks instead of hammering peer[0]!
		edgePool := 0
		for _, p := range peers {
			if p.Role != routing.RoleCoreSeed && p.Role != routing.RoleRelay {
				edgePool++
			}
		}
		for attempt := 0; attempt < len(peers); attempt++ {
			var p SwarmPeer
			if edgePool > 0 && attempt < edgePool {
				p = peers[(shardHint+attempt)%edgePool]
			} else {
				p = peers[attempt]
			}
			raw, err := f.transport.FetchBlockFromPeer(ctx, p.PeerID, blockHash)
			if err != nil {
				f.recordStrike(p.PeerID)
				continue
			}
			sum := sha256.Sum256(raw)
			if hex.EncodeToString(sum[:]) != blockHash {
				f.recordStrike(p.PeerID)
				continue
			}
			if _, err := f.store.PutBlock(raw); err != nil {
				return err
			}
			f.mu.Lock()
			if p.Role == routing.RoleCoreSeed || p.Role == routing.RoleRelay {
				f.stats.CoreSeedBytes += uint64(len(raw))
			} else {
				f.stats.EdgeTerminalByte += uint64(len(raw))
			}
			f.mu.Unlock()
			return nil
		}
	}

	// Out-of-band free public hosting HTTP WebSeed fallback for stalled/missing blocks.
	for _, base := range webSeeds {
		base = strings.TrimRight(strings.TrimSpace(base), "/")
		if base == "" {
			continue
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/"+blockHash, nil)
		if err != nil {
			continue
		}
		resp, err := f.httpClient.Do(req)
		if err != nil {
			continue
		}
		raw, rErr := io.ReadAll(io.LimitReader(resp.Body, MaxBlockSize+1))
		_ = resp.Body.Close()
		if rErr != nil || resp.StatusCode != http.StatusOK || len(raw) > MaxBlockSize {
			continue
		}
		sum := sha256.Sum256(raw)
		if hex.EncodeToString(sum[:]) != blockHash {
			continue
		}
		if _, err := f.store.PutBlock(raw); err != nil {
			return err
		}
		f.mu.Lock()
		f.stats.WebSeedBytes += uint64(len(raw))
		f.mu.Unlock()
		return nil
	}
	return fmt.Errorf("%w: %s", ErrBlockNotFound, blockHash)
}
