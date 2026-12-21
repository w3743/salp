package node

import (
	"context"
	"net"
	"strings"
	"time"

	"github.com/w3743/salp/pkg/identity"
	"github.com/w3743/salp/pkg/transport"
	"github.com/w3743/salp/pkg/updater"
)

func (d *Node) peerUpdateServer() *updater.PeerUpdateServer {
	var trust *identity.TrustStore
	if d.startupUpdater != nil && d.startupUpdater.Trust != nil {
		trust = d.startupUpdater.Trust
	} else {
		trust = d.trust
	}
	return &updater.PeerUpdateServer{
		StageDir: d.updateStageDir(),
		Chunks:   d.chunks,
		Trust:    trust,
	}
}

func (d *Node) servePeerUpdateStream(stream transport.Stream) error {
	return d.peerUpdateServer().ServeConn(stream)
}

func (d *Node) servePeerUpdateFrame(firstLine []byte, conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	_ = d.peerUpdateServer().ServeRequestLine(firstLine, conn)
}

// peerUpdateSources returns deduplicated neighbor sources across the private
// overlay mux and the shared public/LAN fabric. No lock is held while dialing.
func (d *Node) peerUpdateSources() []updater.PeerUpdateSource {
	d.privateMu.Lock()
	mux := d.activeMuxLocked()
	fabric := d.fabric
	roster := d.publicRoster
	var ownerAt string
	if d.privateCRL != nil {
		ownerAt = strings.TrimSpace(d.privateCRL.ownerAt)
	}
	d.privateMu.Unlock()

	selfID := ""
	if d.ident != nil {
		selfID = d.ident.PeerID
	}

	seen := make(map[string]bool)
	var out []updater.PeerUpdateSource

	if mux != nil {
		addMuxPeer := func(peer string) {
			peer = strings.TrimSpace(peer)
			if peer == "" || seen["mux:"+peer] {
				return
			}
			if selfID != "" && (peer == selfID || strings.HasPrefix(peer, selfID+"@")) {
				return
			}
			seen["mux:"+peer] = true
			target := peer
			m := mux
			out = append(out, updater.NewConnPeerUpdateSource(target, func(ctx context.Context) (net.Conn, error) {
				return m.OpenStream(ctx, target, updater.PeerUpdateProtocolID)
			}))
		}
		for _, p := range d.cfg.SyncPeers {
			addMuxPeer(p)
		}
		if ownerAt != "" {
			addMuxPeer(ownerAt)
		}
	}

	if roster != nil && fabric != nil {
		f := fabric
		for _, addr := range roster.pickTargets(8) {
			addr = strings.TrimSpace(addr)
			if addr == "" || seen["fabric:"+addr] {
				continue
			}
			seen["fabric:"+addr] = true
			target := addr
			out = append(out, updater.NewConnPeerUpdateSource(target, func(ctx context.Context) (net.Conn, error) {
				return f.Dial(ctx, target)
			}))
		}
	}

	return out
}
