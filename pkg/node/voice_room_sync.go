package node

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net"
	"time"

	"github.com/w3743/salp/pkg/identity"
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
	// SenderPub/SenderSig bind the frame to a roster member's device key
	// (mirrors the chat v2 trust pattern). Unsigned frames stay tolerated:
	// room state is observation data, not crypto trust.
	SenderPub string `json:"sender_pub,omitempty"`
	SenderSig string `json:"sender_sig,omitempty"`
}

func canonicalVoiceRoomBytes(view voice.VoiceRoomView) []byte {
	b, _ := json.Marshal(view)
	return b
}

// signVoiceRoomFrame attaches the node identity signature and public key.
func (d *Node) signVoiceRoomFrame(fr *publicVoiceRoomFrame) {
	if d.ident == nil || d.ident.SignPrivate == "" || d.ident.SignPublic == "" {
		return
	}
	privRaw, err := base64.RawURLEncoding.DecodeString(d.ident.SignPrivate)
	if err != nil || len(privRaw) != ed25519.PrivateKeySize {
		return
	}
	fr.SenderPub = d.ident.SignPublic
	fr.SenderSig = base64.RawURLEncoding.EncodeToString(
		ed25519.Sign(ed25519.PrivateKey(privRaw), canonicalVoiceRoomBytes(fr.View)))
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
	if fr.SenderSig != "" {
		pubRaw, err := base64.RawURLEncoding.DecodeString(fr.SenderPub)
		if err != nil || len(pubRaw) != ed25519.PublicKeySize {
			return
		}
		sig, err := base64.RawURLEncoding.DecodeString(fr.SenderSig)
		if err != nil {
			return
		}
		if !ed25519.Verify(ed25519.PublicKey(pubRaw), canonicalVoiceRoomBytes(fr.View), sig) {
			return
		}
		if d.publicRoster != nil {
			senderID := identity.PeerIDFromPublic(ed25519.PublicKey(pubRaw))
			member := false
			for _, id := range d.publicRoster.memberIDs() {
				if id == senderID {
					member = true
					break
				}
			}
			if !member {
				return
			}
		}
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
		fr := publicVoiceRoomFrame{Kind: publicGroupVoiceRoomKind, View: view}
		d.signVoiceRoomFrame(&fr)
		raw, err := json.Marshal(fr)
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
