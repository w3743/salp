package mailbox

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"sort"

	"github.com/w3743/salp/pkg/routing"
)

// ReplicaTransport pushes envelopes to remote relay peers.
type ReplicaTransport interface {
	PutReplica(ctx context.Context, peerID string, env BlindEnvelope) error
}

// ReplicaCandidate carries peer role and IPv6 reachability metadata so blind
// mailbox replicas are offloaded onto stable RoleEdgeRelay home terminals
// before falling back to RoleCoreSeed servers.
type ReplicaCandidate struct {
	PeerID     string
	Role       routing.NodeRole
	IsIPv6     bool
	UptimeSecs int64
}

// Replicator stores locally and mirrors envelopes to a target number of
// relay peers. Selection is deterministic from envelope ID + peer ID so all
// nodes converge on the same replica set.
type Replicator struct {
	Store          *Store
	Peers          []string
	Candidates     []ReplicaCandidate
	TargetReplicas int
	Transport      ReplicaTransport
}

// NewReplicator creates a replicator. target defaults to 3 replicas.
func NewReplicator(store *Store, peers []string, target int, transport ReplicaTransport) *Replicator {
	if target <= 0 {
		target = 3
	}
	return &Replicator{Store: store, Peers: append([]string(nil), peers...), TargetReplicas: target, Transport: transport}
}

// SelectTieredReplicas chooses up to count replica peers, prioritizing stable
// IPv6 RoleEdgeRelay terminals first and reserving RoleCoreSeed only as fallback.
func SelectTieredReplicas(envelopeID string, candidates []ReplicaCandidate, count int) []string {
	if count <= 0 || len(candidates) == 0 {
		return nil
	}
	var edgeV6, edgeOther, coreFallback []string
	for _, c := range candidates {
		if c.PeerID == "" || c.Role == routing.RoleLeaf {
			continue
		}
		if c.Role == routing.RoleEdgeRelay {
			if c.IsIPv6 {
				edgeV6 = append(edgeV6, c.PeerID)
			} else {
				edgeOther = append(edgeOther, c.PeerID)
			}
			continue
		}
		coreFallback = append(coreFallback, c.PeerID)
	}
	var chosen []string
	for _, tier := range [][]string{edgeV6, edgeOther, coreFallback} {
		if len(chosen) >= count {
			break
		}
		picked := SelectReplicas(envelopeID, filterPeers(tier, chosen), count-len(chosen))
		chosen = append(chosen, picked...)
	}
	return chosen
}

// SelectReplicas returns up to count deterministic replica peer IDs for
// envelopeID, sorted by rendezvous hash descending.
func SelectReplicas(envelopeID string, peers []string, count int) []string {
	if count <= 0 || len(peers) == 0 {
		return nil
	}
	type scored struct {
		peer  string
		score uint64
	}
	list := make([]scored, 0, len(peers))
	seen := make(map[string]struct{}, len(peers))
	for _, p := range peers {
		if p == "" {
			continue
		}
		if _, ok := seen[p]; ok {
			continue
		}
		seen[p] = struct{}{}
		h := sha256.Sum256([]byte(envelopeID + "\x00" + p))
		list = append(list, scored{peer: p, score: binary.BigEndian.Uint64(h[:8])})
	}
	sort.SliceStable(list, func(i, j int) bool {
		if list[i].score != list[j].score {
			return list[i].score > list[j].score
		}
		return list[i].peer < list[j].peer
	})
	if count > len(list) {
		count = len(list)
	}
	out := make([]string, 0, count)
	for i := 0; i < count; i++ {
		out = append(out, list[i].peer)
	}
	return out
}

// Put stores the envelope locally and replicates it to selected peers.
func (r *Replicator) Put(ctx context.Context, env BlindEnvelope) error {
	if r == nil || r.Store == nil {
		return errors.New("mailbox: replicator has no store")
	}
	var replicas []string
	if len(r.Candidates) > 0 {
		filtered := make([]ReplicaCandidate, 0, len(r.Candidates))
		ex := make(map[string]struct{}, len(env.ReplicaPeers))
		for _, p := range env.ReplicaPeers {
			ex[p] = struct{}{}
		}
		for _, c := range r.Candidates {
			if _, skip := ex[c.PeerID]; !skip {
				filtered = append(filtered, c)
			}
		}
		replicas = SelectTieredReplicas(env.EnvelopeID, filtered, r.TargetReplicas)
	} else {
		replicas = SelectReplicas(env.EnvelopeID, filterPeers(r.Peers, env.ReplicaPeers), r.TargetReplicas)
	}
	env.ReplicaPeers = replicas
	if err := r.Store.PutEnvelope(ctx, env); err != nil {
		return err
	}
	if r.Transport == nil {
		return nil
	}
	var errs []error
	for _, peer := range replicas {
		if err := r.Transport.PutReplica(ctx, peer, env); err != nil {
			errs = append(errs, fmt.Errorf("replica %s: %w", peer, err))
		}
	}
	if len(errs) > 0 {
		return errors.Join(errs...)
	}
	return nil
}

func filterPeers(peers, excluded []string) []string {
	if len(excluded) == 0 {
		return peers
	}
	ex := make(map[string]struct{}, len(excluded))
	for _, p := range excluded {
		ex[p] = struct{}{}
	}
	out := make([]string, 0, len(peers))
	for _, p := range peers {
		if _, ok := ex[p]; !ok {
			out = append(out, p)
		}
	}
	return out
}
