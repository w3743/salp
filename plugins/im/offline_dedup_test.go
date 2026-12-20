package im

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"testing"
	"time"

	"github.com/w3743/salp/pkg/identity"
	"github.com/w3743/salp/pkg/mailbox"
	"github.com/w3743/salp/pkg/sealer"
	"github.com/w3743/salp/pkg/transport"
)

func TestOfflineSenderShutdownMultiPullDeduplicated(t *testing.T) {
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
		admission, err := identity.IssueAdmissionCert(identity.AdmissionCert{
			NetworkID: "offline-dedup-test", PeerID: n.PeerID, SubjectPubKey: n.SignPublic,
			IssuedAt: now.Add(-time.Minute).Unix(), ExpiresAt: now.Add(time.Hour).Unix(),
		}, key)
		if err != nil {
			t.Fatal(err)
		}
		priv, err := n.PrivateKey()
		if err != nil {
			t.Fatal(err)
		}
		cert, verify, err := identity.AdmissionTLS(priv, admission, trust, "offline-dedup-test")
		if err != nil {
			t.Fatal(err)
		}
		m := transport.NewStreamMux(offlineTestBackend{}, 0, cert, verify)
		return n, m
	}

	a, am := newNode()
	b, bm := newNode()
	defer bm.Close()
	relay, rm := newNode()
	defer rm.Close()

	store, err := mailbox.OpenSlotStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := mailbox.RegisterSlotRPC(rm, store); err != nil {
		t.Fatal(err)
	}
	if err := rm.Start(ctx, transport.GlobalMeshConfig{}); err != nil {
		t.Fatal(err)
	}
	replicas := func(m *transport.Mux) func(string) []OfflineMailbox {
		return func(string) []OfflineMailbox {
			return []OfflineMailbox{mailbox.NewSlotClient(m, relay.PeerID+"@"+rm.ListenAddr())}
		}
	}

	var seed [32]byte
	if _, err := rand.Read(seed[:]); err != nil {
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
	sealA, err := sealer.NewPlatformSealer(sealer.SealerConfig{Dir: t.TempDir(), Passphrase: bytes.Repeat([]byte{3}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	sealB, err := sealer.NewPlatformSealer(sealer.SealerConfig{Dir: t.TempDir(), Passphrase: bytes.Repeat([]byte{9}, 32)})
	if err != nil {
		t.Fatal(err)
	}

	// Sender deposits one sealed offline message and shuts down immediately.
	alice := NewService(a)
	if err := alice.ConfigureOffline(t.TempDir(), sealA, trust, []OfflinePeer{sbc}, replicas(am)); err != nil {
		t.Fatal(err)
	}
	if err := alice.DepositOffline(ctx, b.PeerID, []byte("deliver-once-after-sender-off")); err != nil {
		t.Fatalf("DepositOffline: %v", err)
	}
	_ = am.Close()

	// Recipient comes online, pulls twice, restarts from the same dir, and pulls again.
	inboxDir := t.TempDir()
	bob1 := NewService(b)
	if err := bob1.ConfigureOffline(inboxDir, sealB, trust, []OfflinePeer{sac}, replicas(bm)); err != nil {
		t.Fatalf("bob1 ConfigureOffline: %v", err)
	}
	for i := 0; i < 2; i++ {
		n, err := bob1.SyncOfflineInbox(ctx)
		if err != nil {
			t.Fatalf("bob1 SyncOfflineInbox #%d: %v", i+1, err)
		}
		if (i == 0 && n != 1) || (i > 0 && n != 0) {
			t.Fatalf("bob1 SyncOfflineInbox #%d: got n=%d", i+1, n)
		}
	}
	if got := len(bob1.dms); got != 1 || bob1.dms[0].Text != "deliver-once-after-sender-off" {
		t.Fatalf("expected exactly 1 DM before restart, got %+v", bob1.dms)
	}

	bob2 := NewService(b)
	if err := bob2.ConfigureOffline(inboxDir, sealB, trust, []OfflinePeer{sac}, replicas(bm)); err != nil {
		t.Fatalf("bob2 ConfigureOffline: %v", err)
	}
	if n, err := bob2.SyncOfflineInbox(ctx); err != nil || n != 0 {
		t.Fatalf("bob2 SyncOfflineInbox: n=%d err=%v", n, err)
	}
	if got := len(bob2.dms); got != 1 || bob2.dms[0].Text != "deliver-once-after-sender-off" {
		t.Fatalf("expected exactly 1 DM after restart+repull, got %+v", bob2.dms)
	}
}
