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
	publicGroupChatKind   = "salp-public-chat-v1"
	groupStreamProtocolID = "/salp/official/group/1.0"
	groupBroadcastTimeout = 8 * time.Second
)

type publicGroupChatFrame struct {
	Kind    string `json:"kind"`
	GroupID string `json:"group_id"`
	Epoch   uint64 `json:"epoch"`
	From    string `json:"from"`
	Cipher  string `json:"cipher"`
	SentAt  int64  `json:"sent_at"`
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
	if frame.Kind != publicGroupChatKind || frame.GroupID != "public" || frame.From == "" || frame.From == selfID || frame.Cipher == "" {
		writeResp(false, "invalid public chat frame")
		return
	}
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

func (d *Node) broadcastGroupMessage(groupID string, epoch uint64, sender, cipher string) {
	if groupID == "" || sender == "" || cipher == "" {
		return
	}
	go func() {
		defer recoverNodePanic("group-broadcast")
		ctx, cancel := context.WithTimeout(context.Background(), groupBroadcastTimeout)
		defer cancel()
		if groupID == "public" {
			d.broadcastPublicGroupFrame(ctx, groupID, epoch, sender, cipher)
			return
		}
		d.broadcastPrivateGroupFrame(ctx, groupID, epoch, sender, cipher)
	}()
}

func (d *Node) broadcastPublicGroupFrame(ctx context.Context, groupID string, epoch uint64, sender, cipher string) {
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
	raw, err := json.Marshal(publicGroupChatFrame{
		Kind:    publicGroupChatKind,
		GroupID: groupID,
		Epoch:   epoch,
		From:    sender,
		Cipher:  cipher,
		SentAt:  time.Now().Unix(),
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

func (d *Node) broadcastPrivateGroupFrame(ctx context.Context, groupID string, epoch uint64, sender, cipher string) {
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
	inner, err := json.Marshal(map[string]any{"epoch": epoch, "cipher": cipher})
	if err != nil {
		return
	}
	frameRaw, err := json.Marshal(map[string]any{
		"type":     "group_msg",
		"from":     sender,
		"group_id": groupID,
		"payload":  json.RawMessage(inner),
		"sent_at":  time.Now().Unix(),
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
