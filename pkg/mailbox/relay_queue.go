package mailbox

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

// RelayQueueConfig configures the legacy uniform-frame blind mailbox relay
// queue. It is kept as a bounded in-memory store-and-forward primitive.
type RelayQueueConfig struct {
	MaxFrameSize       int
	MaxQueues          int
	MaxFramesPerQueue  int
	MaxFramesPerSender int
	MaxTotalFrames     int
	FrameTTL           time.Duration
	Now                func() time.Time
	NewID              func() (string, error)
}

type relayQueueItem struct {
	ID        string
	SenderKey string
	FrameB64  string
	StoredAt  int64
	ExpiresAt int64
}

// RelayQueue is an in-memory bounded blind mailbox queue keyed by an opaque
// mailbox ID. It never writes to disk and wipes frames on retrieval/expiry.
type RelayQueue struct {
	cfg    RelayQueueConfig
	mu     sync.Mutex
	queues map[string][]relayQueueItem
}

// NewRelayQueue creates a bounded relay queue.
func NewRelayQueue(cfg RelayQueueConfig) *RelayQueue {
	if cfg.MaxFrameSize <= 0 {
		cfg.MaxFrameSize = 8192
	}
	if cfg.FrameTTL <= 0 {
		cfg.FrameTTL = 24 * time.Hour
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.NewID == nil {
		cfg.NewID = func() (string, error) {
			b := make([]byte, 8)
			if _, err := rand.Read(b); err != nil {
				return "", err
			}
			return hex.EncodeToString(b), nil
		}
	}
	return &RelayQueue{cfg: cfg, queues: make(map[string][]relayQueueItem)}
}

// DeriveMailboxID computes the HMAC-derived opaque mailbox identifier.
func DeriveMailboxID(dropSecret, identityKey string) string {
	mac := hmac.New(sha256.New, []byte(strings.TrimSpace(dropSecret)))
	mac.Write([]byte("mbx-v1:" + strings.TrimSpace(identityKey)))
	return hex.EncodeToString(mac.Sum(nil))
}

func (q *RelayQueue) pruneLocked(nowUnix int64) int {
	total := 0
	for k, list := range q.queues {
		kept := list[:0]
		for _, it := range list {
			if it.ExpiresAt > nowUnix {
				kept = append(kept, it)
			} else {
				it.FrameB64 = ""
			}
		}
		if len(kept) == 0 {
			delete(q.queues, k)
		} else {
			q.queues[k] = kept
			total += len(kept)
		}
	}
	return total
}

// Put stores a frame without any sender quota accounting.
func (q *RelayQueue) Put(mailboxID string, frame []byte) (string, error) {
	return q.PutFrom(mailboxID, "", frame)
}

// PutFrom stores a frame with per-sender quota accounting.
func (q *RelayQueue) PutFrom(mailboxID, senderKey string, frame []byte) (string, error) {
	mailboxID = strings.TrimSpace(strings.ToLower(mailboxID))
	if len(mailboxID) < 16 || len(mailboxID) > 128 {
		return "", errors.New("invalid mailbox_id")
	}
	if len(frame) != q.cfg.MaxFrameSize {
		return "", fmt.Errorf("mailbox frame must be %d bytes", q.cfg.MaxFrameSize)
	}
	now := q.cfg.Now().Unix()
	id, err := q.cfg.NewID()
	if err != nil {
		return "", err
	}
	b64 := base64.StdEncoding.EncodeToString(frame)
	q.mu.Lock()
	defer q.mu.Unlock()
	total := q.pruneLocked(now)
	if _, exists := q.queues[mailboxID]; !exists && len(q.queues) >= q.cfg.MaxQueues {
		return "", errors.New("mailbox queue limit reached")
	}
	if total >= q.cfg.MaxTotalFrames {
		return "", errors.New("global mailbox buffer full")
	}
	if senderKey != "" {
		senderCount := 0
		for _, list := range q.queues {
			for _, it := range list {
				if it.SenderKey == senderKey {
					senderCount++
				}
			}
		}
		if senderCount >= q.cfg.MaxFramesPerSender {
			return "", errors.New("sender mailbox quota exceeded")
		}
	}
	queue := q.queues[mailboxID]
	if len(queue) >= q.cfg.MaxFramesPerQueue {
		return "", errors.New("mailbox queue full")
	}
	queue = append(queue, relayQueueItem{
		ID: id, SenderKey: senderKey, FrameB64: b64,
		StoredAt: now, ExpiresAt: now + int64(q.cfg.FrameTTL.Seconds()),
	})
	q.queues[mailboxID] = queue
	return id, nil
}

// Pull removes all unexpired frames for mailboxID and returns their bytes.
func (q *RelayQueue) Pull(mailboxID string) [][]byte {
	mailboxID = strings.TrimSpace(strings.ToLower(mailboxID))
	if mailboxID == "" {
		return nil
	}
	now := q.cfg.Now().Unix()
	q.mu.Lock()
	defer q.mu.Unlock()
	list, ok := q.queues[mailboxID]
	if !ok {
		return nil
	}
	delete(q.queues, mailboxID)
	out := make([][]byte, 0, len(list))
	for i := range list {
		it := list[i]
		list[i].FrameB64 = ""
		if it.ExpiresAt <= now {
			continue
		}
		raw, err := base64.StdEncoding.DecodeString(it.FrameB64)
		if err == nil && len(raw) == q.cfg.MaxFrameSize {
			out = append(out, raw)
		}
	}
	return out
}

// Stats prunes expired entries and returns queue and frame counts.
func (q *RelayQueue) Stats() (queues int, frames int) {
	now := q.cfg.Now().Unix()
	q.mu.Lock()
	defer q.mu.Unlock()
	frames = q.pruneLocked(now)
	return len(q.queues), frames
}

// Clear wipes all queued frames and queue entries.
func (q *RelayQueue) Clear() {
	q.mu.Lock()
	defer q.mu.Unlock()
	for _, list := range q.queues {
		for i := range list {
			list[i].FrameB64 = ""
		}
	}
	q.queues = map[string][]relayQueueItem{}
}
