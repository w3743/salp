package im

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/w3743/salp/pkg/identity"
)

func encodeB64(raw []byte) string {
	return base64.RawURLEncoding.EncodeToString(raw)
}

func makeSignedInvite(t *testing.T, priv ed25519.PrivateKey, groupID, name string, epoch, seq uint64, eventID, targetPub string, epochKey []byte) GroupInvite {
	t.Helper()
	pub := priv.Public().(ed25519.PublicKey)
	inv := GroupInvite{
		GroupID:   groupID,
		Name:      name,
		Epoch:     epoch,
		Seq:       seq,
		EventID:   eventID,
		OwnerPub:  encodeB64(pub),
		TargetPub: targetPub,
		EpochKey:  encodeB64(epochKey),
	}
	sig, err := SignGroupInvite(priv, inv)
	if err != nil {
		t.Fatalf("SignGroupInvite: %v", err)
	}
	inv.Sig = sig
	return inv
}

func serveIMPipe(t *testing.T, svc *Service) net.Conn {
	t.Helper()
	c1, c2 := net.Pipe()
	done := make(chan struct{})
	go func() {
		_ = svc.Serve(t.Context(), c2)
		close(done)
	}()
	t.Cleanup(func() {
		_ = c1.Close()
		<-done
	})
	return c1
}

// Ported from salp_audit/poc/blind_mailbox_im/group_offline_test.go
// (TestGroupEpochKeyHijackByNonOwner) with assertions inverted to enforce
// SALP-H3 (per-sender GRPMSG4 auth + membership + From cross-check) and
// SALP-M10 (owner pinning + GRPINV2 covering EpochKey/Name + Seq collision fix).
func TestGroupEpochKeyHijackAndSenderSpoofingRejected(t *testing.T) {
	ownerIdent, err := identity.GenerateNodeIdentity()
	if err != nil {
		t.Fatal(err)
	}
	ownerPriv, err := ownerIdent.PrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	victimIdent, err := identity.GenerateNodeIdentity()
	if err != nil {
		t.Fatal(err)
	}
	victimPriv, err := victimIdent.PrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	attIdent, err := identity.GenerateNodeIdentity()
	if err != nil {
		t.Fatal(err)
	}
	attPriv, err := attIdent.PrivateKey()
	if err != nil {
		t.Fatal(err)
	}

	victim := NewService(victimIdent)
	conn := serveIMPipe(t, victim)

	k0 := make([]byte, 32)
	_, _ = rand.Read(k0)
	// First owner invite at Seq=1 creates the group on victim and pins OwnerID.
	inv := makeSignedInvite(t, ownerPriv, "g1", "Team", 1, 1, "ev1", victimIdent.PeerID, k0)
	rawInv, _ := json.Marshal(inv)
	resp, err := WriteStreamFrame(conn, StreamFrame{
		Type: "group_invite", From: ownerIdent.PeerID, GroupID: "g1", Payload: rawInv,
	})
	if err != nil || resp["ok"] != true {
		t.Fatalf("owner invite failed: err=%v resp=%+v", err, resp)
	}

	// ATTACK 1 (SALP-M10): non-owner tries to hijack EpochKey with higher Seq.
	kAtt := make([]byte, 32)
	_, _ = rand.Read(kAtt)
	hijack := makeSignedInvite(t, attPriv, "g1", "Hijacked", 1, 2, "ev2", victimIdent.PeerID, kAtt)
	rawHijack, _ := json.Marshal(hijack)
	respHijack, err := WriteStreamFrame(conn, StreamFrame{
		Type: "group_invite", From: attIdent.PeerID, GroupID: "g1", Payload: rawHijack,
	})
	if err != nil || respHijack["ok"] != false {
		t.Fatalf("expected non-owner hijack invite to be rejected: err=%v resp=%+v", err, respHijack)
	}

	// ATTACK 2 (SALP-M10): forwarding member swaps EpochKey or Name on owner-signed invite.
	ownerSeq2 := makeSignedInvite(t, ownerPriv, "g1", "Team-v2", 2, 2, "ev-ok", victimIdent.PeerID, k0)
	swappedKey := ownerSeq2
	swappedKey.EpochKey = encodeB64(kAtt)
	rawSwapKey, _ := json.Marshal(swappedKey)
	if r, err := WriteStreamFrame(conn, StreamFrame{Type: "group_invite", From: attIdent.PeerID, GroupID: "g1", Payload: rawSwapKey}); err != nil || r["ok"] != false {
		t.Fatalf("expected EpochKey-tampered invite to be rejected: err=%v resp=%+v", err, r)
	}
	swappedName := ownerSeq2
	swappedName.Name = "Renamed"
	rawSwapName, _ := json.Marshal(swappedName)
	if r, err := WriteStreamFrame(conn, StreamFrame{Type: "group_invite", From: attIdent.PeerID, GroupID: "g1", Payload: rawSwapName}); err != nil || r["ok"] != false {
		t.Fatalf("expected Name-tampered invite to be rejected: err=%v resp=%+v", err, r)
	}

	// Real owner's GRPMSG4 message still opens and records verified sender.
	now := time.Now().Unix()
	ownerMsg, err := SealGroupPayloadSigned(k0, "g1", 1, ownerPriv, []byte("legit owner message"), now)
	if err != nil {
		t.Fatal(err)
	}
	rawOwnerMsg, _ := json.Marshal(ownerMsg)
	respOwner, err := WriteStreamFrame(conn, StreamFrame{
		Type: "group_msg", From: ownerIdent.PeerID, GroupID: "g1", Payload: rawOwnerMsg,
	})
	if err != nil || respOwner["ok"] != true {
		t.Fatalf("expected legit owner message to succeed: err=%v resp=%+v", err, respOwner)
	}

	// ATTACK 3 (SALP-H3): legacy unsigned GRPMSG3 payload on private group rejected.
	legacyCT, err := SealGroupPayload(k0, "g1", 1, []byte("unsigned legacy"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := victim.OpenGroupMessage("g1", 1, "not-a-member", legacyCT); err == nil {
		t.Fatal("expected legacy unsigned OpenGroupMessage on private group to be rejected")
	}
	respLegacy, err := WriteStreamFrame(conn, StreamFrame{
		Type:    "group_msg",
		From:    "owner-spoofed",
		GroupID: "g1",
		Payload: json.RawMessage(fmt.Sprintf(`{"epoch":1,"cipher":%q}`, legacyCT)),
	})
	if err != nil || respLegacy["ok"] != false {
		t.Fatalf("expected unsigned group_msg frame on private group to be rejected: err=%v resp=%+v", err, respLegacy)
	}

	// ATTACK 4 (SALP-H3): non-member holding the real epoch key signs with own key -> REJECTED.
	nonMemberMsg, err := SealGroupPayloadSigned(k0, "g1", 1, attPriv, []byte("i am not a member"), now)
	if err != nil {
		t.Fatal(err)
	}
	rawNonMember, _ := json.Marshal(nonMemberMsg)
	respNM, err := WriteStreamFrame(conn, StreamFrame{
		Type: "group_msg", From: attIdent.PeerID, GroupID: "g1", Payload: rawNonMember,
	})
	if err != nil || respNM["ok"] != false {
		t.Fatalf("expected non-member signed message to be rejected: err=%v resp=%+v", err, respNM)
	}

	// ATTACK 5 (SALP-H3): valid member signs with own key but claims From="owner-spoofed" -> REJECTED.
	victimMsg, err := SealGroupPayloadSigned(k0, "g1", 1, victimPriv, []byte("spoofing owner"), now)
	if err != nil {
		t.Fatal(err)
	}
	rawVictimMsg, _ := json.Marshal(victimMsg)
	respSpoof, err := WriteStreamFrame(conn, StreamFrame{
		Type: "group_msg", From: "owner-spoofed", GroupID: "g1", Payload: rawVictimMsg,
	})
	if err != nil || respSpoof["ok"] != false {
		t.Fatalf("expected mismatched From='owner-spoofed' to be rejected: err=%v resp=%+v", err, respSpoof)
	}

	// Verify only the single authenticated owner message was recorded.
	victim.mu.RLock()
	msgs := append([]GroupMessage(nil), victim.groups["g1"].Messages...)
	victim.mu.RUnlock()
	if len(msgs) != 1 || msgs[0].Sender != ownerIdent.PeerID || !msgs[0].SenderVerified || msgs[0].SenderPub != inv.OwnerPub {
		t.Fatalf("unexpected group messages: %+v", msgs)
	}
}

func TestFirstInviteSeq1AndExistingGroupAddsTargetMember(t *testing.T) {
	ownerIdent, _ := identity.GenerateNodeIdentity()
	ownerPriv, _ := ownerIdent.PrivateKey()
	carolIdent, _ := identity.GenerateNodeIdentity()

	owner := NewService(ownerIdent)
	if _, err := owner.CreateGroup("g2", "Team"); err != nil {
		t.Fatal(err)
	}
	conn := serveIMPipe(t, owner)

	k := make([]byte, 32)
	_, _ = rand.Read(k)
	// First invite with Seq=1 MUST succeed (no collision with CreateGroup).
	inv := makeSignedInvite(t, ownerPriv, "g2", "Team", 1, 1, "ev-carol", carolIdent.PeerID, k)
	raw, _ := json.Marshal(inv)
	resp, err := WriteStreamFrame(conn, StreamFrame{
		Type: "group_invite", From: ownerIdent.PeerID, GroupID: "g2", Payload: raw,
	})
	if err != nil || resp["ok"] != true {
		t.Fatalf("first invite Seq=1 failed: err=%v resp=%+v", err, resp)
	}

	rec := httptest.NewRecorder()
	owner.ServeTerminal(rec, httptest.NewRequest(http.MethodGet, "/bootstrap", nil))
	if !strings.Contains(rec.Body.String(), carolIdent.PeerID) {
		t.Fatalf("expected invited target %s to be added to Members, bootstrap=%s", carolIdent.PeerID, rec.Body.String())
	}
}

func TestPrivateGroupSignedPersistenceAndRestartEnforcement(t *testing.T) {
	dir := t.TempDir()
	ownerIdent, _ := identity.GenerateNodeIdentity()
	ownerPriv, _ := ownerIdent.PrivateKey()
	memberIdent, _ := identity.GenerateNodeIdentity()
	memberPriv, _ := memberIdent.PrivateKey()
	strangerIdent, _ := identity.GenerateNodeIdentity()
	strangerPriv, _ := strangerIdent.PrivateKey()

	svc := NewService(ownerIdent)
	if err := svc.ConfigureStore(dir); err != nil {
		t.Fatal(err)
	}
	g, err := svc.CreateGroup("priv-persist", "Persist")
	if err != nil {
		t.Fatal(err)
	}
	svc.mu.Lock()
	g.Members[memberIdent.PeerID] = true
	epoch := g.Epoch
	key := append([]byte(nil), g.EpochKey...)
	svc.persistGroupsLocked()
	svc.mu.Unlock()

	msg, err := SealGroupPayloadSigned(key, "priv-persist", epoch, memberPriv, []byte("survives restart"), time.Now().Unix())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.OpenSignedGroupMessage("priv-persist", memberIdent.PeerID, msg); err != nil {
		t.Fatalf("OpenSignedGroupMessage: %v", err)
	}

	// Restart fresh service from same store directory.
	restarted := NewService(ownerIdent)
	if err := restarted.ConfigureStore(dir); err != nil {
		t.Fatal(err)
	}
	restarted.mu.RLock()
	rg := restarted.groups["priv-persist"]
	msgs := append([]GroupMessage(nil), rg.Messages...)
	restarted.mu.RUnlock()
	if len(msgs) != 1 || msgs[0].Text != "survives restart" || msgs[0].Sender != memberIdent.PeerID || !msgs[0].SenderVerified {
		t.Fatalf("unexpected rehydrated private group messages: %+v", msgs)
	}

	// After restart, non-member is still rejected and owner message still works.
	strangerMsg, _ := SealGroupPayloadSigned(key, "priv-persist", epoch, strangerPriv, []byte("intruder"), time.Now().Unix())
	if _, err := restarted.OpenSignedGroupMessage("priv-persist", strangerIdent.PeerID, strangerMsg); err == nil {
		t.Fatal("expected stranger to remain rejected after restart")
	}
	ownerMsg, _ := SealGroupPayloadSigned(key, "priv-persist", epoch, ownerPriv, []byte("owner after restart"), time.Now().Unix())
	if pt, err := restarted.OpenSignedGroupMessage("priv-persist", ownerIdent.PeerID, ownerMsg); err != nil || pt != "owner after restart" {
		t.Fatalf("expected owner message after restart: pt=%q err=%v", pt, err)
	}
}

func TestPublicGroupSignedAndLegacyTransition(t *testing.T) {
	aliceIdent, _ := identity.GenerateNodeIdentity()
	bobIdent, _ := identity.GenerateNodeIdentity()
	alice := NewService(aliceIdent)
	bob := NewService(bobIdent)

	signed, err := alice.SealGroupMessageSigned(PublicGroupID, aliceIdent.PeerID, "signed public hello")
	if err != nil {
		t.Fatalf("SealGroupMessageSigned: %v", err)
	}
	if signed.Version != GroupCryptoVersion || signed.SenderPub == "" || signed.SenderSig == "" {
		t.Fatalf("expected GRPMSG4 fields on public group message: %+v", signed)
	}

	// Mismatched From must be rejected even on public group when signed.
	if _, err := bob.OpenSignedGroupMessage(PublicGroupID, "owner-spoofed", signed); err == nil {
		t.Fatal("expected spoofed From on signed public message to be rejected")
	}
	// Stripping signature while keeping v=4 must NOT downgrade to GRPMSG3.
	stripped := signed
	stripped.SenderSig = ""
	if _, err := bob.OpenSignedGroupMessage(PublicGroupID, aliceIdent.PeerID, stripped); err == nil {
		t.Fatal("expected v=4 message with stripped signature to be rejected")
	}

	pt, err := bob.OpenSignedGroupMessage(PublicGroupID, aliceIdent.PeerID, signed)
	if err != nil || pt != "signed public hello" {
		t.Fatalf("bob failed to open signed public message: pt=%q err=%v", pt, err)
	}

	// Purely legacy GRPMSG3 message on public group still works during transition
	// and is explicitly marked SenderVerified=false.
	legacyCT, err := SealGroupPayload(PublicGroupEpochKey(), PublicGroupID, 1, []byte("legacy public hello"))
	if err != nil {
		t.Fatal(err)
	}
	if pt, err := bob.OpenGroupMessage(PublicGroupID, 1, "legacy-peer", legacyCT); err != nil || pt != "legacy public hello" {
		t.Fatalf("legacy public message failed: pt=%q err=%v", pt, err)
	}
	bob.mu.RLock()
	msgs := append([]GroupMessage(nil), bob.groups[PublicGroupID].Messages...)
	bob.mu.RUnlock()
	if len(msgs) != 2 {
		t.Fatalf("expected 2 public messages, got %d: %+v", len(msgs), msgs)
	}
	if !msgs[0].SenderVerified || msgs[0].Sender != aliceIdent.PeerID {
		t.Fatalf("expected first public msg verified from alice, got %+v", msgs[0])
	}
	if msgs[1].SenderVerified || msgs[1].Sender != "legacy-peer" {
		t.Fatalf("expected legacy public msg marked unverified, got %+v", msgs[1])
	}
}
