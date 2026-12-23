package node

import (
	"context"
	"encoding/json"
	"net"
	"time"

	"github.com/w3743/salp/plugins/voice"
)

// publicGroupVoiceRoomKind carries voice room-state gossip for the built-in
// public group. A separate wire kind keeps room state out of the chat stream
// (no chat-history pollution) and avoids plugins/im, which has no inbound
// dispatch hook (ciphertext is sealed before the node sees it).
const publicGroupVoiceRoomKind = "salp-voice-room-v1"

type publicVoiceRoomFrame struct {
	Kind string              `json:"kind"`
	View voice.VoiceRoomView `json:"view"`
}

func (r *publicRoster) setVoiceRoomFrameHandler(fn func(firstLine []byte, conn net.Conn)) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.onVoiceRoomFrame = fn
}

// handleVoiceRoomFrame applies a peer's room-state broadcast to the local
// voice service (inbound side of the room-state gossip sync).
func (d *Node) handleVoiceRoomFrame(line []byte, conn net.Conn) {
	var fr publicVoiceRoomFrame
	if err := json.Unmarshal(line, &fr); err != nil {
		return
	}
	if fr.View.GroupID == "" || d.voiceRoom == nil {
		return
	}
	d.voiceRoom.ApplyRemoteRoomState(fr.View.GroupID, fr.View)
}

// broadcastVoiceRoomState publishes a local room-state view to public-group
// peers (outbound side). Fire-and-forget: room state is observation data.
func (d *Node) broadcastVoiceRoomState(groupID string, view voice.VoiceRoomView) {
	if groupID == "" {
		return
	}
	go func() {
		defer recoverNodePanic("voice-room-broadcast")
		ctx, cancel := context.WithTimeout(context.Background(), groupBroadcastTimeout)
		defer cancel()
		d.privateMu.Lock()
		roster := d.publicRoster
		fabricDial := d.publicDialFn
		if fabricDial == nil && d.fabric != nil {
			fabricDial = d.fabric.Dial
		}
		d.privateMu.Unlock()
		if roster == nil {
			return
		}
		raw, err := json.Marshal(publicVoiceRoomFrame{Kind: publicGroupVoiceRoomKind, View: view})
		if err != nil {
			return
		}
		wire := append(raw, '\n')
		// Per-peer address chain: overlay leg first (works between nodes on
		// the same virtual net), then a direct TCP dial on the peer's LAN
		// address (latent until the roster listener is kernel-visible).
		for _, t := range roster.pickTargetsTyped(32) {
			var c net.Conn
			var derr error
			if t.FabricAddr != "" && fabricDial != nil {
				c, derr = fabricDial(ctx, t.FabricAddr)
			}
			if (c == nil || derr != nil) && t.LANAddr != "" {
				c, derr = net.DialTimeout("tcp4", t.LANAddr, 5*time.Second)
			}
			if c == nil || derr != nil {
				continue
			}
			_ = c.SetWriteDeadline(time.Now().Add(8 * time.Second))
			_, _ = c.Write(wire)
			c.Close()
		}
	}()
}
