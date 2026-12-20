package im

import (
	"bytes"
	"encoding/json"
	"fmt"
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
