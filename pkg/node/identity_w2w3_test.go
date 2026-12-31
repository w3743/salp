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
	"github.com/w3743/salp/pkg/sealer"
)

// W2: a rootless device (bound device cert, no account root) learns its own
// revocation over gossip and its rebind is then rejected; the control rebind
// before learning passes, pinning the behavior change.
func TestRootlessDeviceLearnsRevocationViaGossip(t *testing.T) {
	ctx := context.Background()
	seal, err := nodeSealer(Config{})
	if err != nil {
		t.Fatal(err)
	}
	acc, err := identity.GenerateAccount("acct-w2")
	if err != nil {
		t.Fatal(err)
	}
	other, err := identity.GenerateAccount("other-w2")
	if err != nil {
		t.Fatal(err)
	}
	dirA, dirB := t.TempDir(), t.TempDir()
	if err := acc.SaveSealed(ctx, seal, filepath.Join(dirA, "account")); err != nil {
		t.Fatal(err)
	}

	// The dirB node is bound without the root: only a device cert lives there.
	n, err := New(Config{Mode: "desktop", Role: "leaf", DataDir: dirB})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = n.Close(ctx) })
	devID := n.ident.PeerID
	devPubRaw, err := base64.RawURLEncoding.DecodeString(n.ident.SignPublic)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := acc.IssueDeviceCert(ed25519.PublicKey(devPubRaw), "rootless-dev", 1, 365*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	bStore := openAccountStore(ctx, dirB, seal, n.ident, false)
	bStore.deviceCert = cert
	if err := bStore.saveCertLocked(ctx, cert); err != nil {
		t.Fatal(err)
	}
	// A freshly opened store must load the cert as the only anchor.
	storeB := openAccountStore(ctx, dirB, seal, n.ident, false)
	if storeB.account != nil {
		t.Fatal("expected a rootless store")
	}
	if storeB.deviceCert == nil {
		t.Fatal("device cert not loaded")
	}

	// Unit-level anchor behavior before the gossip exchange.
	rec, err := acc.RevokeDevice(devID, 7, "lost")
	if err != nil {
		t.Fatal(err)
	}
	wrong, err := other.RevokeDevice("peer-y", 1, "")
	if err != nil {
		t.Fatal(err)
	}
	if n := (&accountStore{}).mergeRemoteRevocations([]identity.DeviceRevocation{*rec}); n != 0 {
		t.Fatalf("no-anchor store applied %d", n)
	}
	if n := storeB.mergeRemoteRevocations([]identity.DeviceRevocation{*wrong}); n != 0 {
		t.Fatalf("foreign-account record applied %d on rootless store", n)
	}

	// Drive a real gossip frame pair: the owner side carries the revocation,
	// the rootless guest side merges it (net.Pipe is synchronous; the peer
	// side reads first and answers with its own frame).
	rA := newPublicRoster("peer-a", "100.64.1.1", 0, nil)
	rB := newPublicRoster("peer-b", "100.64.1.2", 0, nil)
	rA.setRevocationPropagation(
		func() []identity.DeviceRevocation { return []identity.DeviceRevocation{*rec, *wrong} },
		func([]identity.DeviceRevocation) {},
	)
	rB.setRevocationPropagation(
		func() []identity.DeviceRevocation {
			storeB.mu.RLock()
			defer storeB.mu.RUnlock()
			return append([]identity.DeviceRevocation(nil), storeB.revocations...)
		},
		func(recs []identity.DeviceRevocation) { storeB.mergeRemoteRevocations(recs) },
	)
	cA, cB := net.Pipe()
	defer cA.Close()
	defer cB.Close()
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
	dialA := func(ctx context.Context, addr string) (net.Conn, error) { return cA, nil }
	if err := rA.exchangeWith(ctx, dialA, "a"); err != nil {
		t.Fatalf("exchange: %v", err)
	}
	storeB.mu.RLock()
	gotSynced, gotRevs := storeB.revocationsSynced, append([]identity.DeviceRevocation(nil), storeB.revocations...)
	gotBaseline := storeB.revokedSeqByPeer[devID]
	storeB.mu.RUnlock()
	if !gotSynced || len(gotRevs) != 1 || gotRevs[0].PeerID != devID || gotRevs[0].Seq != 7 {
		t.Fatalf("rootless gossip merge = synced %v revs %+v", gotSynced, gotRevs)
	}
	if !storeB.isRevokedDeviceLocked(devID) {
		t.Fatal("rootless device did not gate the revoked peer")
	}
	if gotBaseline != 7 {
		t.Fatalf("baseline after merge = %d, want 7", gotBaseline)
	}

	// Control: before the node's store adopts the learned state, the rebind
	// passes (the pre-W2 behavior the fix must flip).
	adopt := func() {
		n.account.mu.Lock()
		n.account.deviceCert = storeB.deviceCert
		n.account.revocations = append([]identity.DeviceRevocation(nil), storeB.revocations...)
		n.account.revocationsSynced = storeB.revocationsSynced
		n.account.revokedSeqByPeer = storeB.revokedSeqByPeer
		n.account.mu.Unlock()
	}
	rebind := func(seq uint64, name string) int {
		c, err := acc.IssueDeviceCert(ed25519.PublicKey(devPubRaw), name, seq, 365*24*time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := json.Marshal(c)
		r := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/account/device/bind", strings.NewReader(string(body)))
		r.RemoteAddr = "127.0.0.1:10101"
		r.Header.Set("X-Salp-CSRF", n.csrf)
		w := httptest.NewRecorder()
		n.Handler().ServeHTTP(w, r)
		return w.Code
	}
	// The node store starts empty (opened before the cert existed): rebind
	// passes — the blind-rebind control.
	if code := rebind(2, "rootless-dev"); code != http.StatusOK {
		t.Fatalf("control rebind before learning: got %d want 200", code)
	}
	adopt()
	if code := rebind(3, "rootless-dev"); code != http.StatusConflict {
		t.Fatalf("rebind after learning: got %d want 409", code)
	}
}

// W3: a partial restore (older revocation file + newer sealed baseline) must
// not silently un-revoke; an explicit reset makes the file authoritative and
// sticks; a full old-directory restore stays a documented limitation.
func TestAccountRevocationBaselinePartialRestore(t *testing.T) {
	ctx := context.Background()
	seal, err := nodeSealer(Config{})
	if err != nil {
		t.Fatal(err)
	}
	acc, err := identity.GenerateAccount("acct-w3")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := acc.SaveSealed(ctx, seal, filepath.Join(dir, "account")); err != nil {
		t.Fatal(err)
	}
	writeRevFile := func(recs []identity.DeviceRevocation) {
		t.Helper()
		raw, err := json.Marshal(recs)
		if err != nil {
			t.Fatal(err)
		}
		if err := sealer.AtomicWriteSealedFile(ctx, seal, filepath.Join(dir, "account", accountRevokeFile), accountRevokeLabel, raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// Commit peer-x@7 through the store's own write path.
	s1 := openAccountStore(ctx, dir, seal, nil, false)
	rec, err := acc.RevokeDevice("peer-x", 7, "test")
	if err != nil {
		t.Fatal(err)
	}
	s1.mu.Lock()
	s1.revocations = append(s1.revocations, *rec)
	s1.nextSeq = 8
	if err := s1.saveRevocationsLocked(ctx); err != nil {
		t.Fatal(err)
	}
	s1.mu.Unlock()

	// Clean reload: the record is intact, no tombstone.
	s2 := openAccountStore(ctx, dir, seal, nil, false)
	if !s2.isRevokedDeviceLocked("peer-x") {
		t.Fatal("clean load lost the revocation")
	}
	if n := s2.tombstoneCountLocked(); n != 0 {
		t.Fatalf("clean load tombstones = %d", n)
	}

	// Partial restore with a lower sequence: the baseline wins.
	oldRec, err := acc.RevokeDevice("peer-x", 3, "older")
	if err != nil {
		t.Fatal(err)
	}
	writeRevFile([]identity.DeviceRevocation{*oldRec})
	s3 := openAccountStore(ctx, dir, seal, nil, false)
	if !s3.isRevokedDeviceLocked("peer-x") {
		t.Fatal("partial restore un-revoked the peer")
	}
	if s3.revokedSeqByPeer["peer-x"] != 7 {
		t.Fatalf("baseline regressed to %d", s3.revokedSeqByPeer["peer-x"])
	}

	// Stronger form: the record is lost entirely — the tombstone holds.
	writeRevFile([]identity.DeviceRevocation{})
	s4 := openAccountStore(ctx, dir, seal, nil, false)
	if !s4.isRevokedDeviceLocked("peer-x") {
		t.Fatal("tombstone lost")
	}
	if n := s4.tombstoneCountLocked(); n != 1 {
		t.Fatalf("tombstones = %d", n)
	}

	// An explicit reset makes the file authoritative and persists; without
	// the flag the reset sticks (no flip-flop), mirroring allow_crl_reset.
	s5 := openAccountStore(ctx, dir, seal, nil, true)
	if s5.isRevokedDeviceLocked("peer-x") {
		t.Fatal("reset kept the tombstone")
	}
	s6 := openAccountStore(ctx, dir, seal, nil, false)
	if s6.isRevokedDeviceLocked("peer-x") {
		t.Fatal("reset did not stick")
	}

	// Full old-directory restore: both files predate the revocation and are
	// consistent — no detection, the documented limitation (the private CRL
	// scope carries the same class: its sealed sequence lives in the DataDir).
	writeRevFile([]identity.DeviceRevocation{})
	oldState, err := json.Marshal(persistedAccountState{NextSeq: 1})
	if err != nil {
		t.Fatal(err)
	}
	if err := sealer.AtomicWriteSealedFile(ctx, seal, filepath.Join(dir, "account", accountStateFile), accountStateLabel, oldState, 0o600); err != nil {
		t.Fatal(err)
	}
	s7 := openAccountStore(ctx, dir, seal, nil, false)
	if s7.isRevokedDeviceLocked("peer-x") {
		t.Fatal("full old restore should be consistent (documented limitation)")
	}
}
