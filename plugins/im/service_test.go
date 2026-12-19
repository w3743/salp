package im

import (
	"crypto/ecdh"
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
)

func TestServiceRatchetDMStreamAndGroupInvite(t *testing.T) {
	alice := NewService(nil)
	bob := NewService(nil)

	shared := make([]byte, 32)
	_, _ = rand.Read(shared)
	bobDH, _ := ecdh.X25519().GenerateKey(rand.Reader)
	if err := bob.InitRatchetResponder("alice", shared, bobDH); err != nil {
		t.Fatal(err)
	}
	if _, err := alice.InitRatchetInitiator("bob", shared, bobDH.PublicKey()); err != nil {
		t.Fatal(err)
	}

	env, err := alice.EncryptDM("bob", []byte("hello ratchet over builtin stream"))
	if err != nil {
		t.Fatal(err)
	}
	rawEnv, _ := json.Marshal(env)

	c1, c2 := net.Pipe()
	done := make(chan error, 1)
	go func() {
		done <- bob.Serve(t.Context(), c2)
	}()
	for _, payload := range []json.RawMessage{
		json.RawMessage(`{"text":"must not enter inbox"}`),
	} {
		rejected, err := WriteStreamFrame(c1, StreamFrame{Type: "dm", From: "alice", Payload: payload})
		if err != nil || rejected["ok"] != false {
			t.Fatalf("unsealed DM accepted: %+v %v", rejected, err)
		}
	}
	malformed := *env
	malformed.Nonce = "eA"
	malformedRaw, _ := json.Marshal(malformed)
	rejected, err := WriteStreamFrame(c1, StreamFrame{Type: "dm", From: "alice", Payload: malformedRaw})
	if err != nil || rejected["ok"] != false {
		t.Fatalf("invalid nonce accepted: %+v %v", rejected, err)
	}
	resp, err := WriteStreamFrame(c1, StreamFrame{Type: "dm", From: "alice", Payload: rawEnv})
	if err != nil {
		t.Fatalf("write stream frame: %v", err)
	}
	if resp["ok"] != true || resp["preview"] != nil {
		t.Fatalf("unexpected resp: %+v", resp)
	}

	// Late group invite over the same stream with signature verification.
	ownerPub, ownerPriv, _ := ed25519.GenerateKey(rand.Reader)
	grpKey := make([]byte, 32)
	_, _ = rand.Read(grpKey)
	digest := sha256.Sum256([]byte(fmt.Sprintf("GRPINV:%s:%d:%d:%s:%s", "g1", 1, 1, "ev1", "bob")))
	inv := GroupInvite{
		GroupID: "g1", Name: "Core", Epoch: 1, Seq: 1, EventID: "ev1",
		OwnerPub:  base64.RawURLEncoding.EncodeToString(ownerPub),
		TargetPub: "bob", EpochKey: base64.RawURLEncoding.EncodeToString(grpKey),
		Sig: base64.RawURLEncoding.EncodeToString(ed25519.Sign(ownerPriv, digest[:])),
	}
	invRaw, _ := json.Marshal(inv)
	invResp, err := WriteStreamFrame(c1, StreamFrame{Type: "group_invite", From: "alice", GroupID: "g1", Payload: invRaw})
	if err != nil || invResp["ok"] != true {
		t.Fatalf("invite failed: %+v %v", invResp, err)
	}
	// Replay must be rejected.
	replayResp, err := WriteStreamFrame(c1, StreamFrame{Type: "group_invite", From: "alice", GroupID: "g1", Payload: invRaw})
	if err != nil || replayResp["ok"] != false {
		t.Fatalf("replay should fail: %+v %v", replayResp, err)
	}
	_ = c1.Close()
	if err := <-done; err != nil {
		t.Fatalf("serve exit: %v", err)
	}

	// Verify HTTP UI & API under /p/im/
	req := httptest.NewRequest(http.MethodPost, "/p/im/api/groups/create", strings.NewReader(`{"group_id":"g2","name":"Ops"}`))
	rec := httptest.NewRecorder()
	bob.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("create group HTTP %d: %s", rec.Code, rec.Body.String())
	}
	uiReq := httptest.NewRequest(http.MethodGet, "/p/im/", nil)
	uiRec := httptest.NewRecorder()
	bob.ServeHTTP(uiRec, uiReq)
	if uiRec.Code != http.StatusOK || !strings.Contains(uiRec.Body.String(), "hello ratchet over builtin stream") || strings.Contains(uiRec.Body.String(), "must not enter inbox") {
		t.Fatalf("ui status=%d body=%s", uiRec.Code, uiRec.Body.String())
	}
}

func TestPublicGroupSharedKeyAndMembership(t *testing.T) {
	alice := NewService(nil)
	bob := NewService(nil)

	epoch, ct, err := alice.SealGroupMessage(PublicGroupID, "alice", "hello everyone")
	if err != nil {
		t.Fatalf("seal public message: %v", err)
	}
	pt, err := bob.OpenGroupMessage(PublicGroupID, epoch, "alice", ct)
	if err != nil || pt != "hello everyone" {
		t.Fatalf("bob failed to open public message: pt=%q err=%v", pt, err)
	}

	alice.EnsurePublicGroup("peer-b", "peer-a", "peer-b", "")
	got := alice.PublicGroupMembers()
	if len(got) != 2 || got[0] != "peer-a" || got[1] != "peer-b" {
		t.Fatalf("unexpected public group members: %v", got)
	}

	// Ensure a signed invite cannot overwrite the built-in public group.
	ownerPub, ownerPriv, _ := ed25519.GenerateKey(rand.Reader)
	fakeKey := make([]byte, 32)
	_, _ = rand.Read(fakeKey)
	digest := sha256.Sum256([]byte(fmt.Sprintf("GRPINV:%s:%d:%d:%s:%s", PublicGroupID, 2, 2, "hijack", "bob")))
	inv := GroupInvite{
		GroupID: PublicGroupID, Name: "Hijack", Epoch: 2, Seq: 2, EventID: "hijack",
		OwnerPub:  base64.RawURLEncoding.EncodeToString(ownerPub),
		TargetPub: "bob", EpochKey: base64.RawURLEncoding.EncodeToString(fakeKey),
		Sig: base64.RawURLEncoding.EncodeToString(ed25519.Sign(ownerPriv, digest[:])),
	}
	if err := bob.acceptGroupInvite(inv); err == nil {
		t.Fatal("expected public group overwrite invite to be rejected")
	}
}
