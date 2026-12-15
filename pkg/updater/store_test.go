package updater

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/w3743/salp/pkg/transport"
)

type gossipStream struct {
	net.Conn
	protocol string
	peer     string
}

func (s *gossipStream) ProtocolID() string { return s.protocol }
func (s *gossipStream) PeerID() string     { return s.peer }

type gossipMux struct {
	handler func(context.Context, transport.Stream) error
	peer    string
}

func (m *gossipMux) OpenStream(ctx context.Context, peerID, protocolID string) (transport.Stream, error) {
	client, server := net.Pipe()
	go func() {
		_ = m.handler(ctx, &gossipStream{Conn: server, protocol: protocolID, peer: m.peer})
		_ = server.Close()
	}()
	return &gossipStream{Conn: client, protocol: protocolID, peer: peerID}, nil
}
func (m *gossipMux) RegisterProtocol(string, transport.StreamHandler) error { return nil }
func (m *gossipMux) UnregisterProtocol(string)                              {}
func (m *gossipMux) Close() error                                           { return nil }

func TestIndexStoreGossipSyncWithPeer(t *testing.T) {
	entry, trust := makeValidEntry(t)
	storeA, err := OpenIndexStore(t.TempDir(), NewCommunityGuard(trust, CommunityLimits{}))
	if err != nil {
		t.Fatal(err)
	}
	if err := storeA.Add(entry, time.Now()); err != nil {
		t.Fatalf("store A add: %v", err)
	}
	storeB, err := OpenIndexStore(t.TempDir(), NewCommunityGuard(trust, CommunityLimits{}))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	mux := &gossipMux{handler: storeA.HandleGossipStream, peer: "peer-a"}
	merged, err := storeB.SyncWithPeer(ctx, mux, "peer-a")
	if err != nil {
		t.Fatalf("sync with peer: %v", err)
	}
	if merged != 1 {
		t.Fatalf("merged = %d", merged)
	}
	if len(storeB.List()) != 1 {
		t.Fatalf("store B entries = %d", len(storeB.List()))
	}
}
