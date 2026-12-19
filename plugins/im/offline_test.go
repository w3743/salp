package im

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/w3743/salp/pkg/identity"
	"github.com/w3743/salp/pkg/mailbox"
	"github.com/w3743/salp/pkg/sealer"
	"github.com/w3743/salp/pkg/transport"
)

type offlineTestBackend struct{}

func (offlineTestBackend) Start(context.Context, transport.GlobalMeshConfig) error { return nil }
func (offlineTestBackend) Dial(ctx context.Context, addr string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, "tcp", addr)
}
func (offlineTestBackend) Listen(context.Context, uint16) (net.Listener, error) {
	return net.Listen("tcp", "127.0.0.1:0")
}
func (offlineTestBackend) AddPeers([]string) error { return nil }
func (offlineTestBackend) Close() error            { return nil }

type noReceiptWrite struct{ sealer.Sealer }

func (noReceiptWrite) Seal(context.Context, string, []byte) ([]byte, error) {
	return nil, errors.New("test write refused")
}

func TestOfflineIMThroughPinnedRelay(t *testing.T) {
	ctx := t.Context()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	trust := identity.NewTrustStore(pub)
	newNode := func() (*identity.NodeIdentity, *transport.Mux) {
		t.Helper()
		n, err := identity.GenerateNodeIdentity()
		if err != nil {
			t.Fatal(err)
		}
		now := time.Now()
		admission, err := identity.IssueAdmissionCert(identity.AdmissionCert{NetworkID: "offline-test", PeerID: n.PeerID, SubjectPubKey: n.SignPublic, IssuedAt: now.Add(-time.Minute).Unix(), ExpiresAt: now.Add(time.Hour).Unix()}, key)
		if err != nil {
			t.Fatal(err)
		}
		priv, err := n.PrivateKey()
		if err != nil {
			t.Fatal(err)
		}
		cert, verify, err := identity.AdmissionTLS(priv, admission, trust, "offline-test")
		if err != nil {
			t.Fatal(err)
		}
		m := transport.NewStreamMux(offlineTestBackend{}, 0, cert, verify)
		t.Cleanup(func() { _ = m.Close() })
		return n, m
	}
	a, am := newNode()
	b, bm := newNode()
	relay, rm := newNode()
	store, err := mailbox.OpenSlotStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err = mailbox.RegisterSlotRPC(rm, store); err != nil {
		t.Fatal(err)
	}
	if err = rm.Start(ctx, transport.GlobalMeshConfig{}); err != nil {
		t.Fatal(err)
	}
	replicas := func(m *transport.Mux) func(string) []OfflineMailbox {
		return func(string) []OfflineMailbox {
			return []OfflineMailbox{mailbox.NewSlotClient(m, relay.PeerID+"@"+rm.ListenAddr())}
		}
	}
	var seed [32]byte
	if _, err = rand.Read(seed[:]); err != nil {
		t.Fatal(err)
	}
	contact := func(n *identity.NodeIdentity) OfflinePeer {
		t.Helper()
		p, err := OfflineContactFromIdentity(n)
		if err != nil {
			t.Fatal(err)
		}
		return OfflinePeer{p, seed[:]}
	}
	sac, sbc := contact(a), contact(b)
	seal, err := sealer.NewPlatformSealer(sealer.SealerConfig{Dir: t.TempDir(), Passphrase: bytes.Repeat([]byte{7}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	alice := NewService(a)
	if err = alice.ConfigureOffline(t.TempDir(), seal, trust, []OfflinePeer{sbc}, replicas(am)); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/im/offline/send", bytes.NewBufferString(`{"peer_id":"`+b.PeerID+`","text":"test offline content"}`))
	res := httptest.NewRecorder()
	alice.ServeOfflineAPI(res, req)
	if res.Code != 200 {
		t.Fatal(res.Code, res.Body)
	}
	today := time.Now().Unix() / offlineDay
	slot := DeriveBlindedMailboxSlot(seed[:], sbc.Keys.SigningPublicKey, today)
	rows, err := store.Pull(ctx, slot, "", 4)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) == 0 {
		slot = DeriveBlindedMailboxSlot(seed[:], sbc.Keys.SigningPublicKey, today-1)
		rows, err = store.Pull(ctx, slot, "", 4)
	}
	if err != nil || len(rows) != 1 {
		t.Fatal("missing sealed relay entry", err)
	}
	saved := rows[0]
	if len(saved.Ciphertext) != OfflineSmallBucket || bytes.Contains(saved.Ciphertext, []byte("test offline content")) {
		t.Fatal("invalid relay envelope")
	}
	if err = store.Ack(ctx, slot, saved.EnvelopeID, make([]byte, 32)); err == nil {
		t.Fatal("unauthorized ack")
	}
	dir := t.TempDir()
	bob := func(protector sealer.Sealer) *Service {
		s := NewService(b)
		if err := s.ConfigureOffline(dir, protector, trust, []OfflinePeer{sac}, replicas(bm)); err != nil {
			t.Fatal(err)
		}
		return s
	}
	faulty := bob(noReceiptWrite{seal})
	if n, err := faulty.SyncOfflineInbox(ctx); n != 0 || err == nil {
		t.Fatal("expected disk failure and no receipt", n, err)
	}
	if rows, _ := store.Pull(ctx, slot, "", 4); len(rows) != 1 || len(faulty.dms) != 0 {
		t.Fatal("message consumed after failed receipt write")
	}
	good := bob(seal)
	if n, err := good.SyncOfflineInbox(ctx); n != 1 || err != nil {
		t.Fatal("failed end-to-end receive", n, err)
	}
	if len(good.dms) != 1 || good.dms[0].From != a.PeerID || good.dms[0].Text != "test offline content" {
		t.Fatal("incorrect decoded record")
	}
	if rows, _ := store.Pull(ctx, slot, "", 4); len(rows) != 0 {
		t.Fatal("relay was not acknowledged")
	}
	disk, err := os.ReadFile(filepath.Join(dir, saved.EnvelopeID))
	if err != nil || bytes.Contains(disk, []byte("test offline content")) {
		t.Fatal("receipt not sealed", err)
	}
	if err = store.Put(ctx, saved); err != nil {
		t.Fatal(err)
	}
	reboot := bob(seal)
	if n, err := reboot.SyncOfflineInbox(ctx); n != 0 || err != nil || len(reboot.dms) != 1 {
		t.Fatal("dedup failed after reboot", n, err)
	}
	if rows, _ := store.Pull(ctx, slot, "", 4); len(rows) != 0 {
		t.Fatal("lagging replica was not acknowledged")
	}
	req2 := httptest.NewRequest(http.MethodPost, "/api/im/offline/send", bytes.NewBufferString(`{"peer_id":"`+b.PeerID+`","text":"第二条离线消息"}`))
	res2 := httptest.NewRecorder()
	alice.ServeOfflineAPI(res2, req2)
	if res2.Code != 200 {
		t.Fatal(res2.Code, res2.Body)
	}
	if n, err := reboot.SyncOfflineInbox(ctx); n != 1 || err != nil || len(reboot.dms) != 2 {
		t.Fatal("second offline message failed to sync after reboot", n, err, len(reboot.dms))
	}
	after := bob(seal)
	if n, err := after.SyncOfflineInbox(ctx); n != 0 || err != nil {
		t.Fatal("no new messages expected on reopen", n, err)
	}
	if len(after.dms) != 2 {
		t.Fatal("expected 2 dms after reopen", len(after.dms))
	}
	for _, dm := range after.dms {
		if dm.From != a.PeerID {
			t.Fatal("unexpected dm.From", dm.From)
		}
	}
	texts := make(map[string]bool)
	for _, dm := range after.dms {
		texts[dm.Text] = true
	}
	if !texts["test offline content"] || !texts["第二条离线消息"] {
		t.Fatal("expected both texts regardless of order", texts)
	}
	if rows, err := store.Pull(ctx, slot, "", 4); err != nil || len(rows) != 0 {
		t.Fatal("final Pull check: unexpected non-nil error or non-zero rows", err, len(rows))
	}
}
