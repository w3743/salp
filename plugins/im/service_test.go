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
	"path/filepath"
	"strings"
	"testing"

	"github.com/w3743/salp/pkg/mailbox"
)

func TestServiceRatchetDMStreamAndGroupInvite(t *testing.T) {
	mb, err := mailbox.NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	alice := NewService(nil, mb)
	bob := NewService(nil, mb)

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
	if err := bob.DepositOffline(t.Context(), []byte("bob-pub"), []byte("offline-msg")); err != nil {
		t.Fatalf("deposit offline: %v", err)
	}
	_ = filepath.Clean(".")
}
