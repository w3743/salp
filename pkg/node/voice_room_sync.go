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
		dial := d.publicDialFn
		if dial == nil {
			f := d.fabric
			dial = func(ctx context.Context, addr string) (net.Conn, error) {
				// Overlay first, then a direct TCP dial: LAN-preferred
				// roster addresses may not route through the overlay when
				// the peers sit on different virtual networks.
				if f != nil {
					if c, err := f.Dial(ctx, addr); err == nil {
						return c, nil
					}
				}
				return net.DialTimeout("tcp4", addr, 5*time.Second)
			}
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
		for _, addr := range roster.pickTargets(32) {
			c, err := dial(ctx, addr)
			if err != nil {
				continue
			}
			_ = c.SetWriteDeadline(time.Now().Add(8 * time.Second))
			_, _ = c.Write(wire)
			c.Close()
		}
	}()
}
