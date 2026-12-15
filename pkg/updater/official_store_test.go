package updater

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"testing"
	"time"

	"github.com/w3743/salp/pkg/identity"
	"github.com/w3743/salp/pkg/pluginhost/pb"
)

func TestOfficialIndexStoreGossipSync(t *testing.T) {
	var pubs []ed25519.PublicKey
	var privs []ed25519.PrivateKey
	for i := 0; i < 3; i++ {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		pubs = append(pubs, pub)
		privs = append(privs, priv)
	}
	storeA, err := OpenOfficialIndexStore(t.TempDir(), identity.NewTrustStore(pubs[0], pubs[1], pubs[2]))
	if err != nil {
		t.Fatal(err)
	}
	entry := &pb.OfficialIndexEntry{
		CoreVersion: "2.1.0", CoreSequence: 3, Sequence: 7,
		TimestampUnix: time.Now().Unix(), RevokedPluginHashes: []string{"cafebabe"},
	}
	if err := SignOfficialIndex(entry, privs[0], privs[1]); err != nil {
		t.Fatal(err)
	}
	if err := storeA.Apply(entry, time.Now()); err != nil {
		t.Fatalf("apply on A: %v", err)
	}
	trustB := identity.NewTrustStore(pubs[0], pubs[1], pubs[2])
	storeB, err := OpenOfficialIndexStore(t.TempDir(), trustB)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	mux := &gossipMux{handler: storeA.HandleGossipStream, peer: "peer-a"}
	applied, err := storeB.SyncWithPeer(ctx, mux, "peer-a")
	if err != nil {
		t.Fatalf("sync: %v", err)
	}
	if !applied {
		t.Fatal("expected remote official index to be applied")
	}
	if cur := storeB.Current(); cur == nil || cur.GetSequence() != 7 {
		t.Fatalf("B current = %+v", cur)
	}
	if !trustB.IsRevokedHash("cafebabe") {
		t.Fatal("revocation from synced official index not applied")
	}
}
