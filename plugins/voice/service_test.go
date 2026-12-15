package voice

import (
	"net"
	"net/http"
	"net/http/httptest"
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
}
