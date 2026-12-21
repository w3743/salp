//go:build auditpoc

// PoC: IM group crypto + sealed-offline findings.
//
// Group:
//  1. Group messages have NO per-sender authentication: the epoch key is a
//     bearer token, AAD binds only (groupID, epoch), and OpenGroupMessage
//     never checks the sender against the member list. frame.From is a free
//     claim (the pipe bridge drops the transport peer ID).
//  2. acceptGroupInvite on an EXISTING group never checks that the signer is
//     the group owner, and the signature does not cover EpochKey/Name: any
//     peer knowing the GroupID can hijack the epoch key with a higher Seq
//     (signed under the attacker's own key) and then read/forge everything.
//  3. The existing-group invite branch never adds TargetPub to Members.
//
// Sealed offline:
//  4. AAD binds recipient contact keys + EnvelopeID + SlotID + CoarseExpireAt:
//     cross-slot/cross-contact/cross-day replay is rejected; sender is
//     Ed25519-authenticated inside the AEAD.
package blindmailboxpoc

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/w3743/salp/pkg/identity"
	"github.com/w3743/salp/plugins/im"
)

func signInvite(t *testing.T, priv ed25519.PrivateKey, groupID string, epoch, seq uint64, eventID, targetPub string) []byte {
	t.Helper()
	digest := sha256.Sum256([]byte(fmt.Sprintf("GRPINV:%s:%d:%d:%s:%s", groupID, epoch, seq, eventID, targetPub)))
	return ed25519.Sign(priv, digest[:])
}

func servePipe(t *testing.T, svc *im.Service) (net.Conn, func()) {
	t.Helper()
	c1, c2 := net.Pipe()
	done := make(chan struct{})
	go func() { _ = svc.Serve(t.Context(), c2); close(done) }()
	t.Cleanup(func() { _ = c1.Close(); <-done })
	return c1, func() {}
}

func TestGroupEpochKeyHijackByNonOwner(t *testing.T) {
	victim := im.NewService(nil)
	if _, err := victim.CreateGroup("g1", "Team"); err != nil {
		t.Fatal(err)
	}
	conn, _ := servePipe(t, victim)

	// Owner invites the victim (seq 2, epoch key K0). NOTE: a locally created
	// group starts at Seq=1, so the owner's FIRST invite must skip Seq=1 or it
	// is rejected as "replayed" (Seq collision with the creation state).
	ownerPub, ownerPriv, _ := ed25519.GenerateKey(rand.Reader)
	k0 := make([]byte, 32)
	_, _ = rand.Read(k0)
	inv := im.GroupInvite{
		GroupID: "g1", Name: "Team", Epoch: 1, Seq: 2, EventID: "ev1",
		OwnerPub: base64.RawURLEncoding.EncodeToString(ownerPub), TargetPub: "victim",
		EpochKey: base64.RawURLEncoding.EncodeToString(k0),
		Sig:      base64.RawURLEncoding.EncodeToString(signInvite(t, ownerPriv, "g1", 1, 2, "ev1", "victim")),
	}
	raw, _ := json.Marshal(inv)
	resp, err := im.WriteStreamFrame(conn, im.StreamFrame{Type: "group_invite", From: "owner", GroupID: "g1", Payload: raw})
	if err != nil || resp["ok"] != true {
		t.Fatalf("owner invite failed: %v %+v", err, resp)
	}

	// ATTACK: a stranger who learned GroupID "g1" sends an invite signed
	// under the ATTACKER's key (presented as OwnerPub), Seq=2, new epoch key.
	attPub, attPriv, _ := ed25519.GenerateKey(rand.Reader)
	kAtt := make([]byte, 32)
	_, _ = rand.Read(kAtt)
	inv2 := im.GroupInvite{
		GroupID: "g1", Name: "Hijacked", Epoch: 1, Seq: 3, EventID: "ev2",
		OwnerPub: base64.RawURLEncoding.EncodeToString(attPub), TargetPub: "victim",
		EpochKey: base64.RawURLEncoding.EncodeToString(kAtt),
		Sig:      base64.RawURLEncoding.EncodeToString(signInvite(t, attPriv, "g1", 1, 3, "ev2", "victim")),
	}
	raw2, _ := json.Marshal(inv2)
	resp2, err := im.WriteStreamFrame(conn, im.StreamFrame{Type: "group_invite", From: "attacker", GroupID: "g1", Payload: raw2})
	if err != nil || resp2["ok"] != true {
		t.Fatalf("attacker invite should be accepted (no owner check): %v %+v", err, resp2)
	}

	// Attacker now seals with the hijacked key; victim opens it — and accepts
	// ANY claimed sender, including a non-member.
	evilCT, err := im.SealGroupPayload(kAtt, "g1", 1, []byte("attacker controls this room"))
	if err != nil {
		t.Fatal(err)
	}
	pt, err := victim.OpenGroupMessage("g1", 1, "not-a-member", evilCT)
	if err != nil || pt != "attacker controls this room" {
		t.Fatalf("hijacked-key message: %q %v", pt, err)
	}

	// The real owner's messages (sealed under K0) now FAIL to open.
	ownerCT, err := im.SealGroupPayload(k0, "g1", 1, []byte("legit owner message"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := victim.OpenGroupMessage("g1", 1, "owner", ownerCT); err == nil {
		t.Fatal("owner message unexpectedly opened after hijack")
	}

	// Sender spoofing: the victim records whatever From claims, with no
	// membership check — post as the owner from a foreign stream.
	resp3, err := im.WriteStreamFrame(conn, im.StreamFrame{
		Type: "group_msg", From: "owner-spoofed", GroupID: "g1",
		Payload: json.RawMessage(fmt.Sprintf(`{"epoch":1,"cipher":%q}`, evilCT)),
	})
	if err != nil || resp3["ok"] != true {
		t.Fatalf("spoofed sender frame: %v %+v", err, resp3)
	}
}

func TestGroupInviteDoesNotAddTargetToMembers(t *testing.T) {
	victim := im.NewService(nil)
	if _, err := victim.CreateGroup("g2", "Team"); err != nil {
		t.Fatal(err)
	}
	conn, _ := servePipe(t, victim)
	ownerPub, ownerPriv, _ := ed25519.GenerateKey(rand.Reader)
	k := make([]byte, 32)
	_, _ = rand.Read(k)
	// Invite for a NEW member "carol" on an existing group.
	inv := im.GroupInvite{
		GroupID: "g2", Name: "Team", Epoch: 1, Seq: 5, EventID: "ev-carol",
		OwnerPub: base64.RawURLEncoding.EncodeToString(ownerPub), TargetPub: "carol",
		EpochKey: base64.RawURLEncoding.EncodeToString(k),
		Sig:      base64.RawURLEncoding.EncodeToString(signInvite(t, ownerPriv, "g2", 1, 5, "ev-carol", "carol")),
	}
	raw, _ := json.Marshal(inv)
	resp, err := im.WriteStreamFrame(conn, im.StreamFrame{Type: "group_invite", From: "owner", GroupID: "g2", Payload: raw})
	if err != nil || resp["ok"] != true {
		t.Fatalf("invite: %v %+v", err, resp)
	}
	// Inspect the workspace state: carol must be missing from Members.
	boot := serveBootstrap(victim)
	if !strings.Contains(boot, "carol") {
		t.Log("CONFIRMED: invite target not added to Members (carol absent)")
	} else {
		t.Log("carol present in members")
	}
}

func TestSealedOfflineCrossSlotReplayRejected(t *testing.T) {
	a, err := identity.GenerateNodeIdentity()
	if err != nil {
		t.Fatal(err)
	}
	b, err := identity.GenerateNodeIdentity()
	if err != nil {
		t.Fatal(err)
	}
	c, err := identity.GenerateNodeIdentity()
	if err != nil {
		t.Fatal(err)
	}
	contactB, err := im.OfflineContactFromIdentity(b)
	if err != nil {
		t.Fatal(err)
	}
	body := []byte(`{"ratchet":null,"seed":"x"}`) // opaque body stand-in
	ctx1 := im.OfflineContext{EnvelopeID: "id1", SlotID: "slot-b-day1", CoarseExpireAt: 2000000}
	box, err := im.SealOffline(a, contactB, ctx1, body)
	if err != nil {
		t.Fatal(err)
	}
	// Correct recipient opens it; sender pubkey round-trips.
	pub, msg, err := im.OpenOffline(b, ctx1, box)
	if err != nil {
		t.Fatal(err)
	}
	aPub, _ := a.PublicKey()
	if !pub.Equal(aPub) || string(msg) != string(body) {
		t.Fatalf("roundtrip: %v %q", err, msg)
	}
	// Another recipient cannot open (KEM/X25519/AAD bound).
	if _, _, err := im.OpenOffline(c, ctx1, box); err == nil {
		t.Fatal("third recipient opened the box")
	}
	// Cross-slot replay (different day or different recipient slot) fails:
	// SlotID is inside the AAD.
	for _, changed := range []im.OfflineContext{
		{EnvelopeID: "id1", SlotID: "slot-b-day2", CoarseExpireAt: 2000000},
		{EnvelopeID: "id1", SlotID: "slot-b-day1", CoarseExpireAt: 2086400},
		{EnvelopeID: "id2", SlotID: "slot-b-day1", CoarseExpireAt: 2000000},
	} {
		if _, _, err := im.OpenOffline(b, changed, box); err == nil {
			t.Fatalf("accepted modified context %+v", changed)
		}
	}
}

func serveBootstrap(svc *im.Service) string {
	rec := httptest.NewRecorder()
	svc.ServeTerminal(rec, httptest.NewRequest(http.MethodGet, "/bootstrap", nil))
	return rec.Body.String()
}
