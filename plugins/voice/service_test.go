package voice

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestServiceVoiceStreamAndHTTP(t *testing.T) {
	roomKey := []byte("0123456789abcdef0123456789abcdef")
	svc := NewService("alice-pub", "Alice", func(groupID string, epoch uint64) ([]byte, bool) {
		if groupID == "room-1" && epoch == 1 {
			return roomKey, true
		}
		return nil, false
	})
	svc.Join("room-1", "alice-pub", "Alice", "owner")
	svc.Join("room-1", "bob-pub", "Bob", "member")
	if err := svc.SetMute("room-1", "member", "alice-pub", true, true); err == nil {
		t.Fatal("member must not server-mute owner")
	}
	if err := svc.SetMute("room-1", "owner", "bob-pub", true, true); err != nil {
		t.Fatalf("owner server-mute failed: %v", err)
	}

	padded, bucket, err := PadCBR("audio/ogg", []byte("opus-packet"))
	if err != nil {
		t.Fatal(err)
	}
	ts := time.Now().Unix()
	ct, err := SealPayload(roomKey, "room-1", 1, 7, "alice-pub", ts, padded)
	if err != nil {
		t.Fatal(err)
	}
	frame := VoiceFrame{
		Seq: 7, GroupID: "room-1", SenderPub: "alice-pub", SenderName: "Alice",
		KeyEpoch: 1, CipherB64: ct, BucketSize: bucket, Timestamp: ts,
	}

	c1, c2 := net.Pipe()
	done := make(chan error, 1)
	go func() { done <- svc.Serve(t.Context(), c2) }()

	ack, err := SendStreamFrame(c1, frame)
	if err != nil || ack["ok"] != true {
		t.Fatalf("send voice frame failed: %+v %v", ack, err)
	}
	_ = c1.Close()
	if err := <-done; err != nil {
		t.Fatalf("serve exit: %v", err)
	}

	view := svc.RoomView("room-1")
	if view.LatestSeq != 7 || len(view.Participants) != 2 {
		t.Fatalf("unexpected room view: %+v", view)
	}

	req := httptest.NewRequest(http.MethodGet, "/p/voice/api/rooms", nil)
	rec := httptest.NewRecorder()
	svc.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "room-1") {
		t.Fatalf("http rooms: %d %s", rec.Code, rec.Body.String())
	}

	// Join -> Mute -> Leave via HTTP API.
	joinReq := httptest.NewRequest(http.MethodPost, "/p/voice/api/join", strings.NewReader(`{"group_id":"room-2","sign_pub":"carol-pub","alias":"Carol","role":"speaker"}`))
	joinW := httptest.NewRecorder()
	svc.ServeHTTP(joinW, joinReq)
	if joinW.Code != http.StatusOK {
		t.Fatalf("http join %d: %s", joinW.Code, joinW.Body.String())
	}
	muteReq := httptest.NewRequest(http.MethodPost, "/p/voice/api/mute", strings.NewReader(`{"group_id":"room-2","sign_pub":"carol-pub","muted":true}`))
	muteW := httptest.NewRecorder()
	svc.ServeHTTP(muteW, muteReq)
	if muteW.Code != http.StatusOK || !strings.Contains(muteW.Body.String(), `"muted":true`) {
		t.Fatalf("http mute %d: %s", muteW.Code, muteW.Body.String())
	}
	leaveReq := httptest.NewRequest(http.MethodPost, "/p/voice/api/leave", strings.NewReader(`{"group_id":"room-2","sign_pub":"carol-pub"}`))
	leaveW := httptest.NewRecorder()
	svc.ServeHTTP(leaveW, leaveReq)
	if leaveW.Code != http.StatusOK {
		t.Fatalf("http leave %d: %s", leaveW.Code, leaveW.Body.String())
	}
	if len(svc.RoomView("room-2").Participants) != 0 {
		t.Fatalf("expected room-2 empty after leave, got %+v", svc.RoomView("room-2"))
	}
}

func TestVoiceIngestRejectsServerMutedSender(t *testing.T) {
	roomKey := []byte("0123456789abcdef0123456789abcdef")
	svc := NewService("alice-pub", "Alice", func(groupID string, epoch uint64) ([]byte, bool) {
		if groupID == "room-m" && epoch == 1 {
			return roomKey, true
		}
		return nil, false
	})
	svc.Join("room-m", "alice-pub", "Alice", "owner")
	svc.Join("room-m", "bob-pub", "Bob", "member")
	if err := svc.SetMute("room-m", "owner", "bob-pub", true, true); err != nil {
		t.Fatalf("server-mute bob: %v", err)
	}

	padded, bucket, err := PadCBR("audio/ogg", []byte("bob-audio"))
	if err != nil {
		t.Fatal(err)
	}
	ts := time.Now().Unix()
	ct, err := SealPayload(roomKey, "room-m", 1, 1, "bob-pub", ts, padded)
	if err != nil {
		t.Fatal(err)
	}
	frame := VoiceFrame{
		Seq: 1, GroupID: "room-m", SenderPub: "bob-pub", SenderName: "Bob",
		KeyEpoch: 1, CipherB64: ct, BucketSize: bucket, Timestamp: ts,
	}

	if _, err := svc.IngestFrame(frame); err == nil {
		t.Fatal("expected server-muted sender frame to be rejected")
	}
	if svc.RoomView("room-m").LatestSeq != 0 {
		t.Fatalf("expected room latestSeq to remain 0, got %d", svc.RoomView("room-m").LatestSeq)
	}

	// Unmute allows bob's frame through.
	if err := svc.SetMute("room-m", "owner", "bob-pub", false, true); err != nil {
		t.Fatalf("unmute bob: %v", err)
	}
	if _, err := svc.IngestFrame(frame); err != nil {
		t.Fatalf("expected unmuted sender frame to succeed, got %v", err)
	}
	if svc.RoomView("room-m").LatestSeq != 1 {
		t.Fatalf("expected room latestSeq=1 after unmute, got %d", svc.RoomView("room-m").LatestSeq)
	}
}

func TestVoiceFrameSignature(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	senderPub := base64.RawURLEncoding.EncodeToString(pub)
	roomKey := []byte("0123456789abcdef0123456789abcdef")
	svc := NewService(senderPub, "Alice", func(groupID string, epoch uint64) ([]byte, bool) {
		return roomKey, true
	})
	svc.Join("room-1", senderPub, "Alice", "owner")
	padded, bucket, err := PadCBR("audio/ogg", []byte("opus-packet"))
	if err != nil {
		t.Fatal(err)
	}
	ts := time.Now().Unix()
	ct, err := SealPayload(roomKey, "room-1", 1, 7, senderPub, ts, padded)
	if err != nil {
		t.Fatal(err)
	}
	base := VoiceFrame{
		Seq: 7, GroupID: "room-1", SenderPub: senderPub, SenderName: "Alice",
		KeyEpoch: 1, CipherB64: ct, BucketSize: bucket, Timestamp: ts,
	}
	// Unsigned legacy frames stay accepted.
	if _, err := svc.IngestFrame(base); err != nil {
		t.Fatalf("unsigned frame rejected: %v", err)
	}
	// Signed frames verify.
	signed := SignFrame(base, priv)
	if _, err := svc.IngestFrame(signed); err != nil {
		t.Fatalf("signed frame rejected: %v", err)
	}
	// Tampered frame (seq changed after signing) fails verification.
	tampered := signed
	tampered.Seq = 8
	if _, err := svc.IngestFrame(tampered); err == nil {
		t.Fatal("tampered signed frame accepted")
	}
	// Wrong signer fails verification: signature by a foreign key while the
	// advertised SenderPubKey stays the original one.
	_, other, _ := ed25519.GenerateKey(nil)
	badSig := SignFrame(base, other)
	badSig.SenderPubKey = senderPub
	if _, err := svc.IngestFrame(badSig); err == nil {
		t.Fatal("frame signed by foreign key accepted")
	}
	// Opaque peerID-style SenderPub (hash, no recoverable pubkey) verifies
	// when SenderPubKey travels with the frame.
	hexPeer := strings.Repeat("ab", 16)
	ct2, err := SealPayload(roomKey, "room-1", 1, 7, hexPeer, ts, padded)
	if err != nil {
		t.Fatal(err)
	}
	opaque := base
	opaque.SenderPub = hexPeer
	opaque.CipherB64 = ct2
	if _, err := svc.IngestFrame(SignFrame(opaque, priv)); err != nil {
		t.Fatalf("opaque peerID frame with SenderPubKey rejected: %v", err)
	}
	// Same opaque SenderPub without a key source is rejected.
	noKey := SignFrame(opaque, priv)
	noKey.SenderPubKey = ""
	if _, err := svc.IngestFrame(noKey); err == nil {
		t.Fatal("opaque peerID frame without key source accepted")
	}
}

func TestVoiceRoomStateGossip(t *testing.T) {
	roomKey := []byte("0123456789abcdef0123456789abcdef")
	resolver := func(groupID string, epoch uint64) ([]byte, bool) { return roomKey, true }
	svc1 := NewService("pub-a", "A", resolver)
	svc2 := NewService("pub-b", "B", resolver)
	var captured []VoiceRoomView
	svc1.SetRoomStateSink(func(groupID string, view VoiceRoomView) {
		if groupID != "room-1" {
			t.Fatalf("sink groupID = %q", groupID)
		}
		captured = append(captured, view)
	})
	svc1.Join("room-1", "pub-a", "A", "owner")
	svc1.Join("room-1", "pub-b", "B", "member")
	if err := svc1.SetMute("room-1", "owner", "pub-b", true, true); err != nil {
		t.Fatal(err)
	}
	if len(captured) != 3 {
		t.Fatalf("sink fired %d times, want 3", len(captured))
	}
	if len(captured[0].Participants) != 1 || len(captured[2].Participants) != 2 {
		t.Fatalf("unexpected sink views: %d/%d", len(captured[0].Participants), len(captured[2].Participants))
	}
	last := captured[2]
	svc2.ApplyRemoteRoomState("room-1", last)
	v2 := svc2.RoomView("room-1")
	if !v2.Joined {
		t.Fatal("expected applied participant marked joined")
	}
	for _, p := range v2.Participants {
		if p.SignPub == "pub-b" && !p.ServerMuted {
			t.Fatal("remote server-mute not mirrored")
		}
	}
	// Both directions mirror: un-mute (false,true) flips the flag back.
	if err := svc1.SetMute("room-1", "owner", "pub-b", false, true); err != nil {
		t.Fatal(err)
	}
	svc2.ApplyRemoteRoomState("room-1", captured[3])
	for _, p := range svc2.RoomView("room-1").Participants {
		if p.SignPub == "pub-b" && p.ServerMuted {
			t.Fatal("remote un-mute not mirrored")
		}
	}
	// Departures converge: last-view-wins replacement removes X.
	svc1.Join("room-1", "pub-c", "C", "member")
	svc1.Leave("room-1", "pub-c")
	svc2.ApplyRemoteRoomState("room-1", captured[5])
	for _, p := range svc2.RoomView("room-1").Participants {
		if p.SignPub == "pub-c" {
			t.Fatal("departed participant not converged")
		}
	}
	if !svc2.RoomView("room-1").Joined {
		t.Fatal("expected surviving participant still joined after convergence")
	}
	if len(captured) != 6 {
		t.Fatalf("sink fired %d times, want 6", len(captured))
	}
}

func TestVoiceStrictSigMode(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	senderPub := base64.RawURLEncoding.EncodeToString(pub)
	roomKey := []byte("0123456789abcdef0123456789abcdef")
	svc := NewService(senderPub, "Alice", func(groupID string, epoch uint64) ([]byte, bool) {
		return roomKey, true
	})
	svc.Join("room-1", senderPub, "Alice", "owner")
	padded, bucket, err := PadCBR("audio/ogg", []byte("opus-packet"))
	if err != nil {
		t.Fatal(err)
	}
	ts := time.Now().Unix()
	ct, err := SealPayload(roomKey, "room-1", 1, 7, senderPub, ts, padded)
	if err != nil {
		t.Fatal(err)
	}
	base := VoiceFrame{
		Seq: 7, GroupID: "room-1", SenderPub: senderPub, SenderName: "Alice",
		KeyEpoch: 1, CipherB64: ct, BucketSize: bucket, Timestamp: ts,
	}
	// Default (lenient): unsigned accepted.
	if _, err := svc.IngestFrame(base); err != nil {
		t.Fatalf("lenient unsigned rejected: %v", err)
	}
	t.Setenv("SALP_VOICE_STRICT_SIG", "1")
	if _, err := svc.IngestFrame(base); err == nil {
		t.Fatal("strict mode accepted unsigned frame")
	}
	// Signed frames survive strict mode.
	if _, err := svc.IngestFrame(SignFrame(base, priv)); err != nil {
		t.Fatalf("strict mode rejected signed frame: %v", err)
	}
}

func TestVoiceReplayWindow(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	senderPub := base64.RawURLEncoding.EncodeToString(pub)
	roomKey := []byte("0123456789abcdef0123456789abcdef")
	svc := NewService(senderPub, "Alice", func(groupID string, epoch uint64) ([]byte, bool) {
		return roomKey, true
	})
	svc.Join("room-1", senderPub, "Alice", "owner")
	padded, bucket, err := PadCBR("audio/ogg", []byte("opus-packet"))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Unix()
	mk := func(ts int64) VoiceFrame {
		ct, err := SealPayload(roomKey, "room-1", 1, 7, senderPub, ts, padded)
		if err != nil {
			t.Fatal(err)
		}
		return VoiceFrame{Seq: 7, GroupID: "room-1", SenderPub: senderPub, SenderName: "Alice", KeyEpoch: 1, CipherB64: ct, BucketSize: bucket, Timestamp: ts}
	}
	if _, err := svc.IngestFrame(mk(now)); err != nil {
		t.Fatalf("fresh frame rejected: %v", err)
	}
	if _, err := svc.IngestFrame(mk(now - 3600)); err == nil {
		t.Fatal("stale replayed frame accepted")
	}
	if _, err := svc.IngestFrame(mk(now + 3600)); err == nil {
		t.Fatal("far-future frame accepted")
	}
	_ = priv
}

func TestVoiceStrictReplayMonotonicSeq(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	senderPub := base64.RawURLEncoding.EncodeToString(pub)
	roomKey := []byte("0123456789abcdef0123456789abcdef")
	svc := NewService(senderPub, "Alice", func(groupID string, epoch uint64) ([]byte, bool) {
		return roomKey, true
	})
	svc.Join("room-1", senderPub, "Alice", "owner")
	padded, bucket, err := PadCBR("audio/ogg", []byte("opus-packet"))
	if err != nil {
		t.Fatal(err)
	}
	ts := time.Now().Unix()
	ct7, err := SealPayload(roomKey, "room-1", 1, 7, senderPub, ts, padded)
	if err != nil {
		t.Fatal(err)
	}
	ct8, err := SealPayload(roomKey, "room-1", 1, 8, senderPub, ts, padded)
	if err != nil {
		t.Fatal(err)
	}
	f7 := VoiceFrame{Seq: 7, GroupID: "room-1", SenderPub: senderPub, SenderName: "Alice", KeyEpoch: 1, CipherB64: ct7, BucketSize: bucket, Timestamp: ts}
	f8 := VoiceFrame{Seq: 8, GroupID: "room-1", SenderPub: senderPub, SenderName: "Alice", KeyEpoch: 1, CipherB64: ct8, BucketSize: bucket, Timestamp: ts}
	t.Setenv("SALP_VOICE_STRICT_REPLAY", "1")
	if _, err := svc.IngestFrame(f7); err != nil {
		t.Fatalf("first seq rejected: %v", err)
	}
	if _, err := svc.IngestFrame(f7); err == nil {
		t.Fatal("strict replay accepted duplicate seq")
	}
	if _, err := svc.IngestFrame(f8); err != nil {
		t.Fatalf("advancing seq rejected: %v", err)
	}
	t.Setenv("SALP_VOICE_STRICT_REPLAY", "0")
	if _, err := svc.IngestFrame(f8); err != nil {
		t.Fatalf("lenient mode rejected duplicate seq: %v", err)
	}
}

func TestVoiceStrictReplayPerSender(t *testing.T) {
	roomKey := []byte("0123456789abcdef0123456789abcdef")
	svc := NewService("self-pub", "Self", func(groupID string, epoch uint64) ([]byte, bool) {
		return roomKey, true
	})
	svc.Join("room-1", "pub-a", "A", "owner")
	svc.Join("room-1", "pub-b", "B", "member")
	padded, bucket, err := PadCBR("audio/ogg", []byte("opus-packet"))
	if err != nil {
		t.Fatal(err)
	}
	ts := time.Now().Unix()
	sealed := func(sender string, epoch, seq uint64) VoiceFrame {
		ct, err := SealPayload(roomKey, "room-1", epoch, seq, sender, ts, padded)
		if err != nil {
			t.Fatal(err)
		}
		return VoiceFrame{Seq: seq, GroupID: "room-1", SenderPub: sender, SenderName: sender, KeyEpoch: epoch, CipherB64: ct, BucketSize: bucket, Timestamp: ts}
	}
	t.Setenv("SALP_VOICE_STRICT_REPLAY", "1")
	if _, err := svc.IngestFrame(sealed("pub-a", 1, 5)); err != nil {
		t.Fatalf("sender A first frame rejected: %v", err)
	}
	if _, err := svc.IngestFrame(sealed("pub-b", 1, 1)); err != nil {
		t.Fatalf("sender B first frame rejected under global high-water: %v", err)
	}
	if _, err := svc.IngestFrame(sealed("pub-a", 1, 5)); err == nil {
		t.Fatal("duplicate seq from A accepted")
	}
	if _, err := svc.IngestFrame(sealed("pub-a", 2, 0)); err != nil {
		t.Fatalf("restarted sender (epoch bump) rejected: %v", err)
	}
}

func TestVoiceRemoteApplyEmptyViewDeletesRoom(t *testing.T) {
	svc := NewService("self-pub", "Self", func(groupID string, epoch uint64) ([]byte, bool) {
		return []byte("0123456789abcdef0123456789abcdef"), true
	})
	svc.mu.Lock()
	svc.mu.Unlock()
	svc.ApplyRemoteRoomState("room-1", VoiceRoomView{GroupID: "room-1", Participants: []VoiceParticipant{{SignPub: "pub-x"}}})
	svc.mu.RLock()
	_, ok := svc.rooms["room-1"]
	svc.mu.RUnlock()
	if !ok {
		t.Fatal("populated remote view did not create room")
	}
	svc.ApplyRemoteRoomState("room-1", VoiceRoomView{GroupID: "room-1"})
	svc.mu.RLock()
	_, ok = svc.rooms["room-1"]
	svc.mu.RUnlock()
	if ok {
		t.Fatal("empty remote view left room behind (leave parity broken)")
	}
}

func TestVoiceLeaveEmptyRoomBroadcastsEmptyView(t *testing.T) {
	svc := NewService("self-pub", "Self", func(groupID string, epoch uint64) ([]byte, bool) {
		return []byte("0123456789abcdef0123456789abcdef"), true
	})
	var got []VoiceRoomView
	svc.SetRoomStateSink(func(groupID string, view VoiceRoomView) { got = append(got, view) })
	svc.Join("room-1", "pub-a", "A", "owner")
	svc.Leave("room-1", "pub-a")
	if len(got) != 2 {
		t.Fatalf("sink fired %d times, want 2 (join + empty-room leave)", len(got))
	}
	last := got[len(got)-1]
	if last.GroupID != "room-1" || len(last.Participants) != 0 {
		t.Fatalf("empty-room leave did not broadcast empty view: %+v", last)
	}
}

func TestVoiceAPIEmptySignPubDefaultsToSelf(t *testing.T) {
	svc := NewService("self-pub", "Self", func(groupID string, epoch uint64) ([]byte, bool) {
		return []byte("0123456789abcdef0123456789abcdef"), true
	})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		svc.ServeHTTP(w, r)
	}))
	defer srv.Close()
	post := func(path, body string) map[string]any {
		resp, err := http.Post(srv.URL+path, "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out map[string]any
		if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		return out
	}
	joined := post("/api/join", `{"group_id":"room-1","alias":"Self"}`)
	if joined["joined"] != true {
		t.Fatalf("empty sign_pub join did not key self: %+v", joined)
	}
	muted := post("/api/mute", `{"group_id":"room-1","muted":true}`)
	if muted["my_muted"] != true {
		t.Fatalf("empty sign_pub mute did not key self: %+v", muted)
	}
	post("/api/leave", `{"group_id":"room-1"}`)
	resp, err := http.Get(srv.URL + "/api/rooms")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var rooms struct {
		Rooms []VoiceRoomView `json:"rooms"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&rooms); err != nil {
		t.Fatal(err)
	}
	for _, r := range rooms.Rooms {
		if r.GroupID == "room-1" && len(r.Participants) != 0 {
			t.Fatalf("room-1 not emptied after default-key leave: %+v", r)
		}
	}
}

func TestVoiceStrictReplayNonce(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	senderPub := base64.RawURLEncoding.EncodeToString(pub)
	roomKey := []byte("0123456789abcdef0123456789abcdef")
	svc := NewService(senderPub, "Alice", func(groupID string, epoch uint64) ([]byte, bool) {
		return roomKey, true
	})
	svc.Join("room-1", senderPub, "Alice", "owner")
	padded, bucket, err := PadCBR("audio/ogg", []byte("opus-packet"))
	if err != nil {
		t.Fatal(err)
	}
	ts := time.Now().Unix()
	mk := func(seq uint64, nonce string) VoiceFrame {
		c, err := SealPayload(roomKey, "room-1", 1, seq, senderPub, ts, padded)
		if err != nil {
			t.Fatal(err)
		}
		return VoiceFrame{Seq: seq, GroupID: "room-1", SenderPub: senderPub, SenderName: "Alice", KeyEpoch: 1, CipherB64: c, BucketSize: bucket, Timestamp: ts, Nonce: nonce}
	}
	// Lenient: duplicate nonce accepted.
	if _, err := svc.IngestFrame(mk(7, "n1")); err != nil {
		t.Fatalf("first nonce frame rejected: %v", err)
	}
	if _, err := svc.IngestFrame(mk(8, "n1")); err != nil {
		t.Fatalf("lenient duplicate nonce rejected: %v", err)
	}
	t.Setenv("SALP_VOICE_STRICT_REPLAY", "1")
	if _, err := svc.IngestFrame(mk(9, "n2")); err != nil {
		t.Fatalf("strict fresh nonce rejected: %v", err)
	}
	if _, err := svc.IngestFrame(mk(10, "n2")); err == nil {
		t.Fatal("strict accepted duplicate nonce")
	}
}

func TestVoiceNonceDupDoesNotConsumeSeq(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	senderPub := base64.RawURLEncoding.EncodeToString(pub)
	roomKey := []byte("0123456789abcdef0123456789abcdef")
	svc := NewService(senderPub, "Alice", func(groupID string, epoch uint64) ([]byte, bool) {
		return roomKey, true
	})
	svc.Join("room-1", senderPub, "Alice", "owner")
	padded, bucket, err := PadCBR("audio/ogg", []byte("opus-packet"))
	if err != nil {
		t.Fatal(err)
	}
	ts := time.Now().Unix()
	mk := func(seq uint64, nonce string) VoiceFrame {
		c, err := SealPayload(roomKey, "room-1", 1, seq, senderPub, ts, padded)
		if err != nil {
			t.Fatal(err)
		}
		return VoiceFrame{Seq: seq, GroupID: "room-1", SenderPub: senderPub, SenderName: "Alice", KeyEpoch: 1, CipherB64: c, BucketSize: bucket, Timestamp: ts, Nonce: nonce}
	}
	t.Setenv("SALP_VOICE_STRICT_REPLAY", "1")
	if _, err := svc.IngestFrame(mk(7, "n1")); err != nil {
		t.Fatalf("first nonce frame rejected: %v", err)
	}
	if _, err := svc.IngestFrame(mk(8, "n1")); err == nil {
		t.Fatal("dup nonce at larger seq accepted")
	}
	if _, err := svc.IngestFrame(mk(8, "n2")); err != nil {
		t.Fatalf("legit frame at same seq rejected after nonce dup: %v", err)
	}
}

func TestVoiceRoomPersistence(t *testing.T) {
	path := filepath.Join(t.TempDir(), "voice-rooms.json")
	t.Setenv("SALP_VOICE_ROOMS_FILE", path)
	svc1 := NewService("self-a", "A", func(groupID string, epoch uint64) ([]byte, bool) {
		return []byte("0123456789abcdef0123456789abcdef"), true
	})
	svc1.Join("room-1", "pub-a", "A", "owner")
	svc1.Join("room-1", "pub-b", "B", "member")
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("rooms file not written: %v", err)
	}
	svc2 := NewService("self-a", "A", func(groupID string, epoch uint64) ([]byte, bool) {
		return []byte("0123456789abcdef0123456789abcdef"), true
	})
	v := svc2.RoomView("room-1")
	if v.GroupID != "room-1" || len(v.Participants) != 2 {
		t.Fatalf("rooms did not survive restart: %+v", v)
	}
	svc2.Leave("room-1", "pub-a")
	svc2.Leave("room-1", "pub-b")
	svc3 := NewService("self-a", "A", func(groupID string, epoch uint64) ([]byte, bool) {
		return []byte("0123456789abcdef0123456789abcdef"), true
	})
	if v := svc3.RoomView("room-1"); len(v.Participants) != 0 {
		t.Fatalf("empty room deletion not persisted: %+v", v)
	}
}
