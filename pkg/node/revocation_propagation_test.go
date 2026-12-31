package node

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/w3743/salp/pkg/identity"
)

func TestRevocationPropagationIntegration(t *testing.T) {
	ctx := context.Background()
	seal, err := nodeSealer(Config{})
	if err != nil {
		t.Fatal(err)
	}
	acc, err := identity.GenerateAccount("acct-prop")
	if err != nil {
		t.Fatal(err)
	}
	dirA, dirB := t.TempDir(), t.TempDir()
	if err := acc.SaveSealed(ctx, seal, filepath.Join(dirA, "account")); err != nil {
		t.Fatal(err)
	}
	if err := acc.SaveSealed(ctx, seal, filepath.Join(dirB, "account")); err != nil {
		t.Fatal(err)
	}
	storeA := openAccountStore(ctx, dirA, seal, nil, false)
	storeB := openAccountStore(ctx, dirB, seal, nil, false)
	rA := newPublicRoster("peer-a", "100.64.1.1", 0, nil)
	rB := newPublicRoster("peer-b", "100.64.1.2", 0, nil)
	cloneRevs := func(s *accountStore) func() []identity.DeviceRevocation {
		return func() []identity.DeviceRevocation {
			s.mu.RLock()
			defer s.mu.RUnlock()
			return append([]identity.DeviceRevocation(nil), s.revocations...)
		}
	}
	mergeInto := func(s *accountStore) func([]identity.DeviceRevocation) {
		return func(recs []identity.DeviceRevocation) { s.mergeRemoteRevocations(recs) }
	}
	rA.setRevocationPropagation(cloneRevs(storeA), mergeInto(storeA))
	rB.setRevocationPropagation(cloneRevs(storeB), mergeInto(storeB))
	n, err := New(Config{Mode: "desktop", Role: "leaf", DataDir: dirB})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = n.Close(ctx) })
	devID := n.ident.PeerID
	rec, err := acc.RevokeDevice(devID, 1, "test")
	if err != nil {
		t.Fatal(err)
	}
	storeA.mu.Lock()
	storeA.revocations = append(storeA.revocations, *rec)
	storeA.mu.Unlock()

	// Drive real gossip frames over one pipe pair: net.Pipe is synchronous,
	// so the peer side reads the frame first and answers with its own.
	cA, cB := net.Pipe()
	defer cA.Close()
	defer cB.Close()
	dialA := func(ctx context.Context, addr string) (net.Conn, error) { return cA, nil }
	go func() {
		if in, rerr := readPublicGroupFrame(cB); rerr == nil && (in.Kind == publicGroupGossipKindV2 || in.Kind == publicGroupGossipKind) {
			now := time.Now()
			entries := []publicPeerEntry{{PeerID: in.PeerID, FabricIPv4: in.FabricIPv4, AccountID: in.AccountID, DeviceCert: in.DeviceCert, SeenAt: now.Unix(), Trusted: true, SenderKey: in.SenderPub}}
			entries = append(entries, in.Peers...)
			rB.merge(now, entries...)
			rB.applyRemoteRevocations(in.Revocations)
			_ = writePublicGroupFrame(cB, rB.buildFrame(now))
		}
	}()
	if err := rA.exchangeWith(ctx, dialA, "a"); err != nil {
		t.Fatalf("exchange: %v", err)
	}
	storeB.mu.RLock()
	gotSynced, gotRevs := storeB.revocationsSynced, append([]identity.DeviceRevocation(nil), storeB.revocations...)
	storeB.mu.RUnlock()
	if !gotSynced || len(gotRevs) != 1 || gotRevs[0].PeerID != devID {
		t.Fatalf("gossip merge = synced %v revs %+v", gotSynced, gotRevs)
	}
	// Restart: a fresh store over the same sealed dir keeps revocations, the
	// synced flag and the gate; the node's store is swapped to it.
	storeB2 := openAccountStore(ctx, dirB, seal, nil, false)
	if !storeB2.isRevokedDeviceLocked(devID) {
		t.Fatal("revoked peer not gated after restart")
	}
	storeB2.mu.RLock()
	if !storeB2.revocationsSynced {
		t.Fatal("synced flag lost across restart")
	}
	storeB2.mu.RUnlock()
	// The node keeps its own store identity; adopt the reloaded revocation
	// state so the bind handler sees the restarted store's view.
	n.account.mu.Lock()
	n.account.revocations = append([]identity.DeviceRevocation(nil), storeB2.revocations...)
	n.account.revocationsSynced = storeB2.revocationsSynced
	n.account.mu.Unlock()

	// Rebind of the revoked device cert is rejected by the bind handler.
	devPubRaw, derr := base64.RawURLEncoding.DecodeString(n.ident.SignPublic)
	if derr != nil {
		t.Fatal(derr)
	}
	cert, err := acc.IssueDeviceCert(ed25519.PublicKey(devPubRaw), "dev-x", 1, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(cert)
	r := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/account/device/bind", strings.NewReader(string(body)))
	r.RemoteAddr = "127.0.0.1:10101"
	r.Header.Set("X-Salp-CSRF", n.csrf)
	w := httptest.NewRecorder()
	n.Handler().ServeHTTP(w, r)
	if w.Code != http.StatusConflict {
		t.Fatalf("rebind of revoked device: got %d want 409: %s", w.Code, w.Body.String())
	}
}
