package node

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/w3743/salp/pkg/transport"
)

const (
	// publicGroupChatKind is the legacy unsigned public chat wire kind
	// (GRPMSG3). It remains accepted only during transition and is recorded
	// with SenderVerified=false unless valid GRPMSG4 signature fields are set.
	// (The gossip/LAN v1 kinds carry the REPORT-4 F10 sunset registration —
	// see the kind block in public_group_sync.go; this chat transition has
	// its own GRPMSG3→GRPMSG4 semantics.)
	publicGroupChatKind = "salp-public-chat-v1"
	// publicGroupChatKindV2 carries GRPMSG4 per-sender Ed25519-signed payloads.
	// Note on public-group trust model: the built-in "public" group uses a
	// deterministic shared epoch key (PublicGroupEpochKey()), so ANY node can
	// decrypt traffic and membership is open (not gated by an invite list).
	// V2 signatures still bind each message to its sender's Ed25519 device key
	// (From must match PeerIDFromPublic(sender_pub)), preventing impersonation.
	publicGroupChatKindV2 = "salp-public-chat-v2"
	groupCryptoVersionV4  = 4
	groupStreamProtocolID = "/salp/official/group/1.0"
	groupBroadcastTimeout = 8 * time.Second
)

type publicGroupChatFrame struct {
	Kind      string `json:"kind"`
	Version   int    `json:"v,omitempty"`
	GroupID   string `json:"group_id"`
	Epoch     uint64 `json:"epoch"`
	From      string `json:"from"`
	SenderPub string `json:"sender_pub,omitempty"`
	SentAt    int64  `json:"sent_at"`
	SenderSig string `json:"sender_sig,omitempty"`
	Cipher    string `json:"cipher"`
}

func (d *Node) handleGroupStream(ctx context.Context, stream transport.Stream) error {
	if d.serveGroupStream == nil {
		_ = stream.Close()
		return nil
	}
	return d.serveGroupStream(ctx, stream)
}

func (d *Node) handlePublicGroupChatFrame(line []byte, conn net.Conn) {
	defer conn.Close()
	writeResp := func(ok bool, errMsg string) {
		raw, _ := json.Marshal(map[string]any{"ok": ok, "error": errMsg})
		_, _ = conn.Write(append(raw, '\n'))
	}
	var frame publicGroupChatFrame
	if err := json.Unmarshal(line, &frame); err != nil {
		writeResp(false, "invalid frame")
		return
	}
	selfID := ""
	if d.ident != nil {
		selfID = d.ident.PeerID
	}
	validKind := frame.Kind == publicGroupChatKindV2 || frame.Kind == publicGroupChatKind
	if !validKind || frame.GroupID != "public" || frame.From == "" || frame.From == selfID || frame.Cipher == "" {
		writeResp(false, "invalid public chat frame")
		return
	}
	hasSigFields := frame.Kind == publicGroupChatKindV2 || frame.Version != 0 || frame.SenderPub != "" || frame.SenderSig != ""
	if hasSigFields {
		if frame.Version != groupCryptoVersionV4 || frame.SenderPub == "" || frame.SenderSig == "" {
			writeResp(false, "invalid signed public chat frame")
			return
		}
		if d.onInboundSignedGroupMsg == nil {
			writeResp(false, "im handler unavailable")
			return
		}
		if _, err := d.onInboundSignedGroupMsg(frame.GroupID, frame.From, frame.Version, frame.Epoch, frame.Cipher, frame.SenderPub, frame.SentAt, frame.SenderSig); err != nil {
			writeResp(false, err.Error())
			return
		}
		writeResp(true, "")
		return
	}
	// Legacy unsigned salp-public-chat-v1 transition path (recorded SenderVerified=false).
	if d.onInboundGroupMsg == nil {
		writeResp(false, "im handler unavailable")
		return
	}
	if _, err := d.onInboundGroupMsg(frame.GroupID, frame.Epoch, frame.From, frame.Cipher); err != nil {
		writeResp(false, err.Error())
		return
	}
	writeResp(true, "")
}

func (d *Node) broadcastSignedGroupMessage(groupID, sender string, version int, epoch uint64, cipher, senderPub string, sentAt int64, senderSig string) {
	if groupID == "" || sender == "" || cipher == "" {
		return
	}
	if sentAt == 0 {
		sentAt = time.Now().Unix()
	}
	go func() {
		defer recoverNodePanic("group-broadcast")
		ctx, cancel := context.WithTimeout(context.Background(), groupBroadcastTimeout)
		defer cancel()
		if groupID == "public" {
			d.broadcastPublicGroupFrame(ctx, groupID, sender, version, epoch, cipher, senderPub, sentAt, senderSig)
			return
		}
		d.broadcastPrivateGroupFrame(ctx, groupID, sender, version, epoch, cipher, senderPub, sentAt, senderSig)
	}()
}

func (d *Node) broadcastPublicGroupFrame(ctx context.Context, groupID, sender string, version int, epoch uint64, cipher, senderPub string, sentAt int64, senderSig string) {
	d.privateMu.Lock()
	roster := d.publicRoster
	dial := d.publicDialFn
	if dial == nil && d.fabric != nil {
		f := d.fabric
		dial = f.Dial
	}
	d.privateMu.Unlock()
	if roster == nil || dial == nil {
		return
	}
	targets := roster.pickTargets(32)
	if len(targets) == 0 {
		return
	}
	kind := publicGroupChatKind
	if version == groupCryptoVersionV4 && senderPub != "" && senderSig != "" {
		kind = publicGroupChatKindV2
	}
	raw, err := json.Marshal(publicGroupChatFrame{
		Kind:      kind,
		Version:   version,
		GroupID:   groupID,
		Epoch:     epoch,
		From:      sender,
		SenderPub: senderPub,
		SentAt:    sentAt,
		SenderSig: senderSig,
		Cipher:    cipher,
	})
	if err != nil {
		return
	}
	payload := append(raw, '\n')
	var wg sync.WaitGroup
	sem := make(chan struct{}, 8)
	for _, addr := range targets {
		addr := addr
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer recoverNodePanic("public-group-dial")
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				return
			}
			conn, err := dial(ctx, addr)
			if err != nil {
				return
			}
			defer conn.Close()
			if dl, ok := ctx.Deadline(); ok {
				_ = conn.SetDeadline(dl)
			}
			if _, err := conn.Write(payload); err != nil {
				return
			}
			// Wait for the 1-line JSON ACK so the peer receives the full frame before close/RST.
			_, _ = bufio.NewReader(io.LimitReader(conn, 4096)).ReadBytes('\n')
		}()
	}
	wg.Wait()
}

func (d *Node) broadcastPrivateGroupFrame(ctx context.Context, groupID, sender string, version int, epoch uint64, cipher, senderPub string, sentAt int64, senderSig string) {
	d.privateMu.Lock()
	mux := d.activeMuxLocked()
	var ownerAt string
	if d.privateCRL != nil {
		ownerAt = strings.TrimSpace(d.privateCRL.ownerAt)
	}
	d.privateMu.Unlock()
	if mux == nil {
		return
	}
	selfID := ""
	if d.ident != nil {
		selfID = d.ident.PeerID
	}
	seen := make(map[string]bool)
	var peers []string
	addPeer := func(p string) {
		p = strings.TrimSpace(p)
		if p == "" || seen[p] {
			return
		}
		if selfID != "" && (p == selfID || strings.HasPrefix(p, selfID+"@")) {
			return
		}
		seen[p] = true
		peers = append(peers, p)
	}
	for _, p := range d.cfg.SyncPeers {
		addPeer(p)
	}
	if ownerAt != "" {
		addPeer(ownerAt)
	}
	if len(peers) == 0 {
		return
	}
	inner, err := json.Marshal(map[string]any{
		"v":          version,
		"epoch":      epoch,
		"cipher":     cipher,
		"sender_pub": senderPub,
		"sent_at":    sentAt,
		"sender_sig": senderSig,
	})
	if err != nil {
		return
	}
	frameRaw, err := json.Marshal(map[string]any{
		"type":     "group_msg",
		"from":     sender,
		"group_id": groupID,
		"payload":  json.RawMessage(inner),
		"sent_at":  sentAt,
	})
	if err != nil {
		return
	}
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(frameRaw)))
	var wg sync.WaitGroup
	for _, peer := range peers {
		peer := peer
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer recoverNodePanic("private-group-dial")
			s, err := mux.OpenStream(ctx, peer, groupStreamProtocolID)
			if err != nil {
				return
			}
			defer s.Close()
			if dl, ok := ctx.Deadline(); ok {
				_ = s.SetDeadline(dl)
			}
			if _, err := s.Write(lenBuf[:]); err != nil {
				return
			}
			if _, err := s.Write(frameRaw); err != nil {
				return
			}
			// Drain reply length + body so the peer handler completes cleanly.
			var rLen [4]byte
			_, _ = s.Read(rLen[:])
		}()
	}
	wg.Wait()
}
