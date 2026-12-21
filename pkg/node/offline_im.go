//go:build builtin_official_plugins

package node

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/w3743/salp/pkg/mailbox"
	"github.com/w3743/salp/plugins/im"
)

func (d *Node) configureOfflineIM(bundle *builtinBundle) error {
	var svc *im.Service
	for _, p := range bundle.Plugins {
		if v, ok := p.(*im.Service); ok {
			svc = v
			break
		}
	}
	if svc != nil {
		d.imWorkspace = http.HandlerFunc(svc.ServeTerminal)
		d.ensurePublicGroup = func(members ...string) { svc.EnsurePublicGroup(members...) }
		d.publicGroupMembers = svc.PublicGroupMembers
		d.onInboundGroupMsg = svc.OpenGroupMessage
		d.onInboundSignedGroupMsg = func(groupID, sender string, version int, epoch uint64, cipher, senderPub string, sentAt int64, senderSig string) (string, error) {
			return svc.OpenSignedGroupMessage(groupID, sender, im.SignedGroupPayload{
				Version:   version,
				Epoch:     epoch,
				Cipher:    cipher,
				SenderPub: senderPub,
				SentAt:    sentAt,
				SenderSig: senderSig,
			})
		}
		d.serveGroupStream = svc.Serve
		svc.SetSignedGroupBroadcastHook(d.broadcastSignedGroupMessage)
		d.privateMu.Lock()
		fabricReady := d.fabric != nil
		d.privateMu.Unlock()
		if fabricReady {
			d.ensurePublicGroup()
		}
	}
	if d.cfg.OfflineContactsFile == "" && len(d.cfg.OfflineMailboxPeers) == 0 {
		if svc != nil {
			d.offlineAPI = svc.ServeOfflineAPI
		}
		return nil
	}
	if svc == nil || d.activeMux() == nil || d.cfg.OfflineContactsFile == "" || len(d.cfg.OfflineMailboxPeers) == 0 || len(d.cfg.OfflineMailboxPeers) > 32 {
		return errors.New("offline IM requires an admitted overlay, contact file and configured replica peers")
	}
	var ids []string
	pinned := make(map[string]string)
	for _, peer := range d.cfg.OfflineMailboxPeers {
		id, addr, ok := strings.Cut(peer, "@")
		raw, err := hex.DecodeString(id)
		host, port, addrErr := net.SplitHostPort(addr)
		if !ok || err != nil || len(raw) != 16 || id != hex.EncodeToString(raw) || addrErr != nil || host == "" || port == "" || id == d.ident.PeerID || pinned[id] != "" {
			return errors.New("invalid or repeated mailbox replica peer")
		}
		ids = append(ids, id)
		pinned[id] = peer
	}
	f, err := os.Open(d.cfg.OfflineContactsFile)
	if err != nil {
		return err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, 1<<20+1))
	if err != nil || len(raw) > 1<<20 {
		return errors.New("offline contact file could not be read or exceeds limit")
	}
	defer clear(raw)
	var contacts []im.OfflinePeer
	if json.Unmarshal(raw, &contacts) != nil {
		return errors.New("invalid offline contact file")
	}
	replicas := func(slot string) []im.OfflineMailbox {
		selected := mailbox.SelectReplicas(slot, ids, 3)
		out := make([]im.OfflineMailbox, 0, len(selected))
		mux := d.activeMux()
		if mux == nil {
			return out
		}
		for _, id := range selected {
			out = append(out, mailbox.NewSlotClient(mux, pinned[id]))
		}
		return out
	}
	if err = svc.ConfigureOffline(filepath.Join(d.cfg.DataDir, "im-receipts"), d.sealer, d.trust, contacts, replicas); err != nil {
		return err
	}
	d.offlineAPI = svc.ServeOfflineAPI
	d.pollOffline = svc.SyncOfflineInbox
	return nil
}
