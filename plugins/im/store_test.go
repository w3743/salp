package im

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestMessageStoreBidirectional100RestartReconcile(t *testing.T) {
	const (
		convID = "priv-ab"
		perDir = 100
	)
	dirA := t.TempDir()
	dirB := t.TempDir()

	storeA, err := OpenMessageStore(dirA)
	if err != nil {
		t.Fatalf("open storeA: %v", err)
	}
	storeB, err := OpenMessageStore(dirB)
	if err != nil {
		t.Fatalf("open storeB: %v", err)
	}

	// Send 100 sequenced messages from A->B and 100 from B->A.
	// Simulate every 5th message initially failing (left for retry),
	// and every 3rd message arriving twice (dedup test).
	sendBatch := func(senderID string, src, dst *MessageStore) {
		for i := 1; i <= perDir; i++ {
			msg, err := src.RecordOutgoing(convID, senderID, fmt.Sprintf("%s-msg-%d", senderID, i))
			if err != nil {
				t.Fatalf("RecordOutgoing %s #%d: %v", senderID, i, err)
			}
			if msg.Seq != uint64(i) {
				t.Fatalf("expected seq %d, got %d", i, msg.Seq)
			}
			if i%5 == 0 {
				// Simulate transient disconnect: leave unacked in retry queue.
				continue
			}
			inserted, err := dst.RecordIncoming(msg)
			if err != nil || !inserted {
				t.Fatalf("RecordIncoming %s #%d: inserted=%v err=%v", senderID, i, inserted, err)
			}
			if i%3 == 0 {
				// Duplicate delivery must be ignored idempotently.
				dupInserted, err := dst.RecordIncoming(msg)
				if err != nil || dupInserted {
					t.Fatalf("duplicate %s #%d should be ignored: inserted=%v err=%v", senderID, i, dupInserted, err)
				}
			}
			if err := src.Ack(msg.MessageID); err != nil {
				t.Fatalf("Ack %s: %v", msg.MessageID, err)
			}
		}
	}

	sendBatch("peer-A", storeA, storeB)
	sendBatch("peer-B", storeB, storeA)

	// Verify retry queue holds exactly 20 messages per side before restart.
	if got := len(storeA.PendingRetries(3)); got != 20 {
		t.Fatalf("expected 20 pending retries on A, got %d", got)
	}
	if got := len(storeB.PendingRetries(3)); got != 20 {
		t.Fatalf("expected 20 pending retries on B, got %d", got)
	}

	// Simulate restart of both A and B.
	storeA, err = OpenMessageStore(dirA)
	if err != nil {
		t.Fatalf("reopen storeA: %v", err)
	}
	storeB, err = OpenMessageStore(dirB)
	if err != nil {
		t.Fatalf("reopen storeB: %v", err)
	}

	// Flush pending retries after reconnect.
	flushRetries := func(src, dst *MessageStore) {
		for _, m := range src.PendingRetries(3) {
			if err := src.MarkAttempt(m.MessageID); err != nil {
				t.Fatalf("MarkAttempt: %v", err)
			}
			if inserted, err := dst.RecordIncoming(m); err != nil || !inserted {
				t.Fatalf("retry RecordIncoming %s: inserted=%v err=%v", m.MessageID, inserted, err)
			}
			if err := src.Ack(m.MessageID); err != nil {
				t.Fatalf("retry Ack %s: %v", m.MessageID, err)
			}
		}
	}
	flushRetries(storeA, storeB)
	flushRetries(storeB, storeA)

	// Restart a second time and verify 0 missing, 0 duplicate, 200 confirmed each.
	storeA, err = OpenMessageStore(dirA)
	if err != nil {
		t.Fatalf("second reopen storeA: %v", err)
	}
	storeB, err = OpenMessageStore(dirB)
	if err != nil {
		t.Fatalf("second reopen storeB: %v", err)
	}

	for _, tc := range []struct {
		name  string
		store *MessageStore
	}{
		{"A", storeA},
		{"B", storeB},
	} {
		msgs := tc.store.Messages(convID)
		if len(msgs) != 2*perDir {
			t.Fatalf("%s: expected %d total messages, got %d", tc.name, 2*perDir, len(msgs))
		}
		if got := tc.store.ConfirmedCount(convID); got != 2*perDir {
			t.Fatalf("%s: expected %d confirmed messages, got %d", tc.name, 2*perDir, got)
		}
		if pending := tc.store.PendingRetries(0); len(pending) != 0 {
			t.Fatalf("%s: expected 0 pending retries, got %d", tc.name, len(pending))
		}
		seen := make(map[string]bool, len(msgs))
		seqCount := map[string]uint64{}
		for _, m := range msgs {
			if seen[m.MessageID] {
				t.Fatalf("%s: duplicate message %s", tc.name, m.MessageID)
			}
			seen[m.MessageID] = true
			seqCount[m.Sender]++
			if m.Seq != seqCount[m.Sender] {
				t.Fatalf("%s: sequence gap for %s: expected %d got %d", tc.name, m.Sender, seqCount[m.Sender], m.Seq)
			}
		}
	}
}

func TestIMServiceStoreHTTPEndpoints(t *testing.T) {
	dir := t.TempDir()
	svc := NewService(nil)

	// Unconfigured store returns 503.
	rr := httptest.NewRecorder()
	svc.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/p/im/api/store/messages?conv_id=g1", nil))
	if rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 before ConfigureStore, got %d", rr.Code)
	}

	if err := svc.ConfigureStore(dir); err != nil {
		t.Fatalf("ConfigureStore: %v", err)
	}
	msg, err := svc.Store().RecordOutgoing("g1", "peer-A", "hello persisted")
	if err != nil {
		t.Fatalf("RecordOutgoing: %v", err)
	}

	// Retry endpoint shows unacked outgoing message.
	rr = httptest.NewRecorder()
	svc.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/p/im/api/store/retries", nil))
	if rr.Code != http.StatusOK || !bytes.Contains(rr.Body.Bytes(), []byte(msg.MessageID)) {
		t.Fatalf("expected retry list to include %s, got code=%d body=%s", msg.MessageID, rr.Code, rr.Body.String())
	}

	// ACK endpoint confirms the message.
	body, _ := json.Marshal(map[string]string{"message_id": msg.MessageID})
	rr = httptest.NewRecorder()
	svc.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/p/im/api/store/ack", bytes.NewReader(body)))
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on ack, got %d body=%s", rr.Code, rr.Body.String())
	}

	// Restart service with same directory and verify via HTTP GET.
	restarted := NewService(nil)
	if err := restarted.ConfigureStore(dir); err != nil {
		t.Fatalf("restarted ConfigureStore: %v", err)
	}
	rr = httptest.NewRecorder()
	restarted.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/p/im/api/store/messages?conv_id=g1", nil))
	var resp struct {
		OK             bool                `json:"ok"`
		ConfirmedCount int                 `json:"confirmed_count"`
		Messages       []PersistentMessage `json:"messages"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil || !resp.OK || resp.ConfirmedCount != 1 || len(resp.Messages) != 1 {
		t.Fatalf("unexpected HTTP messages after restart: err=%v body=%s", err, rr.Body.String())
	}
}

func TestIMServiceSealAndOpenPersistToStore(t *testing.T) {
	dirA := t.TempDir()
	dirB := t.TempDir()
	alice := NewService(nil)
	bob := NewService(nil)
	if err := alice.ConfigureStore(dirA); err != nil {
		t.Fatalf("alice ConfigureStore: %v", err)
	}
	if err := bob.ConfigureStore(dirB); err != nil {
		t.Fatalf("bob ConfigureStore: %v", err)
	}
	ep, ct, err := alice.SealGroupMessage(PublicGroupID, "alice", "hello persisted group")
	if err != nil {
		t.Fatalf("SealGroupMessage: %v", err)
	}
	if _, err := bob.OpenGroupMessage(PublicGroupID, ep, "alice", ct); err != nil {
		t.Fatalf("OpenGroupMessage: %v", err)
	}
	// Duplicate open must not create a duplicate store entry.
	if _, err := bob.OpenGroupMessage(PublicGroupID, ep, "alice", ct); err != nil {
		t.Fatalf("duplicate OpenGroupMessage: %v", err)
	}

	restartedA := NewService(nil)
	restartedB := NewService(nil)
	if err := restartedA.ConfigureStore(dirA); err != nil {
		t.Fatalf("restartedA ConfigureStore: %v", err)
	}
	if err := restartedB.ConfigureStore(dirB); err != nil {
		t.Fatalf("restartedB ConfigureStore: %v", err)
	}
	if msgs := restartedA.Store().Messages(PublicGroupID); len(msgs) != 1 || msgs[0].Text != "hello persisted group" {
		t.Fatalf("expected persisted outgoing message on A, got %+v", msgs)
	}
	if msgs := restartedB.Store().Messages(PublicGroupID); len(msgs) != 1 || msgs[0].Text != "hello persisted group" {
		t.Fatalf("expected single deduplicated incoming message on B, got %+v", msgs)
	}
}

func makeTestPNG(w, h int, c color.RGBA) []byte {
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			img.SetRGBA(x, y, c)
		}
	}
	var buf bytes.Buffer
	_ = png.Encode(&buf, img)
	return buf.Bytes()
}

func TestIMServiceImageSendOpenMediaAndRestart(t *testing.T) {
	dirA := t.TempDir()
	dirB := t.TempDir()
	alice := NewService(nil)
	bob := NewService(nil)
	if err := alice.ConfigureStore(dirA); err != nil {
		t.Fatal(err)
	}
	if err := bob.ConfigureStore(dirB); err != nil {
		t.Fatal(err)
	}

	raw := makeTestPNG(16, 12, color.RGBA{R: 255, G: 80, B: 40, A: 255})
	body, _ := json.Marshal(map[string]string{
		"group_id":    PublicGroupID,
		"file_name":   "sunset.png",
		"caption":     "nice view",
		"data_base64": base64.StdEncoding.EncodeToString(raw),
	})
	rr := httptest.NewRecorder()
	alice.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/p/im/api/groups/send-image", bytes.NewReader(body)))
	if rr.Code != http.StatusOK {
		t.Fatalf("send-image failed: code=%d body=%s", rr.Code, rr.Body.String())
	}
	var sendResp struct {
		OK     bool            `json:"ok"`
		Epoch  uint64          `json:"epoch"`
		Cipher string          `json:"cipher"`
		Image  ImageAttachment `json:"image"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &sendResp); err != nil || !sendResp.OK || sendResp.Image.ID == "" {
		t.Fatalf("unexpected send-image resp: err=%v body=%s", err, rr.Body.String())
	}
	if sendResp.Image.Width != 16 || sendResp.Image.Height != 12 || sendResp.Image.MimeType != "image/png" {
		t.Fatalf("unexpected image metadata: %+v", sendResp.Image)
	}

	// Bob decrypts the ciphertext frame.
	if _, err := bob.OpenGroupMessage(PublicGroupID, sendResp.Epoch, "alice", sendResp.Cipher); err != nil {
		t.Fatalf("bob OpenGroupMessage: %v", err)
	}

	// Restart both services and verify metadata + raw media bytes survive.
	reA := NewService(nil)
	reB := NewService(nil)
	if err := reA.ConfigureStore(dirA); err != nil {
		t.Fatal(err)
	}
	if err := reB.ConfigureStore(dirB); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		svc  *Service
	}{{"A", reA}, {"B", reB}} {
		rr = httptest.NewRecorder()
		tc.svc.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/p/im/api/media/"+sendResp.Image.ID, nil))
		if rr.Code != http.StatusOK || !bytes.Equal(rr.Body.Bytes(), raw) {
			t.Fatalf("%s: expected persisted media bytes code=%d len=%d want=%d", tc.name, rr.Code, rr.Body.Len(), len(raw))
		}
		msgs := tc.svc.Store().Messages(PublicGroupID)
		if len(msgs) != 1 || msgs[0].Image == nil || msgs[0].Image.ID != sendResp.Image.ID || msgs[0].Text != "nice view" {
			t.Fatalf("%s: unexpected hydrated messages: %+v", tc.name, msgs)
		}
	}
}

func TestMessageStoreChronologicalOrderAndPrivateGroupRestart(t *testing.T) {
	dir := t.TempDir()
	svc := NewService(nil)
	if err := svc.ConfigureStore(dir); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.CreateGroup("team-1", "Team One"); err != nil {
		t.Fatal(err)
	}
	_, _ = svc.Store().RecordIncoming(PersistentMessage{MessageID: "m2", ConvID: "team-1", Sender: "bob", Seq: 1, Text: "second", SentAt: 200})
	_, _ = svc.Store().RecordIncoming(PersistentMessage{MessageID: "m1", ConvID: "team-1", Sender: "zoe", Seq: 1, Text: "first", SentAt: 100})

	reloaded := NewService(nil)
	if err := reloaded.ConfigureStore(dir); err != nil {
		t.Fatal(err)
	}
	reloaded.mu.RLock()
	g, ok := reloaded.groups["team-1"]
	reloaded.mu.RUnlock()
	if !ok || g.Name != "Team One" {
		t.Fatalf("expected private group team-1 to persist across restart, got ok=%v g=%+v", ok, g)
	}
	if len(g.Messages) != 2 || g.Messages[0].Text != "first" || g.Messages[1].Text != "second" {
		t.Fatalf("expected chronological order [first, second], got %+v", g.Messages)
	}
}
