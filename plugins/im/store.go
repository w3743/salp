package im

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

const messageStoreFile = "messages.json"

// PersistentMessage is a sequenced, deduplicated, ACK-tracked chat message
// persisted to disk so confirmed messages survive restarts with zero loss or
// duplication.
type PersistentMessage struct {
	MessageID string `json:"message_id"`
	ConvID    string `json:"conv_id"`
	Sender    string `json:"sender"`
	Seq       uint64 `json:"seq"`
	Text      string `json:"text"`
	SentAt    int64  `json:"sent_at"`
	Outgoing  bool   `json:"outgoing,omitempty"`
	Acked     bool   `json:"acked,omitempty"`
	AckedAt   int64  `json:"acked_at,omitempty"`
	Attempts  int    `json:"attempts,omitempty"`
}

type messageStoreDisk struct {
	Version  int                          `json:"version"`
	NextSeq  map[string]uint64            `json:"next_seq"`
	Messages map[string]PersistentMessage `json:"messages"`
}

// MessageStore persists sequenced chat messages, ACKs, and retry counters
// atomically using temp-file write + fsync + rename.
type MessageStore struct {
	mu   sync.Mutex
	path string
	data messageStoreDisk
}

func seqKey(convID, sender string) string {
	return convID + "\x00" + sender
}

func makeMessageID(convID, sender string, seq uint64) string {
	return fmt.Sprintf("%s:%s:%d", convID, sender, seq)
}

// OpenMessageStore loads an existing message store from dir or initializes an
// empty one if no store file exists yet.
func OpenMessageStore(dir string) (*MessageStore, error) {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return nil, errors.New("im: store directory required")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	path := filepath.Join(dir, messageStoreFile)
	s := &MessageStore{
		path: path,
		data: messageStoreDisk{
			Version:  1,
			NextSeq:  make(map[string]uint64),
			Messages: make(map[string]PersistentMessage),
		},
	}
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	var loaded messageStoreDisk
	if err := json.Unmarshal(raw, &loaded); err != nil {
		return nil, fmt.Errorf("im: corrupt message store: %w", err)
	}
	if loaded.NextSeq == nil {
		loaded.NextSeq = make(map[string]uint64)
	}
	if loaded.Messages == nil {
		loaded.Messages = make(map[string]PersistentMessage)
	}
	s.data = loaded
	return s, nil
}

// RecordOutgoing assigns the next monotonic sequence number for (convID, sender),
// creates an unacknowledged outgoing message, and persists it atomically.
func (s *MessageStore) RecordOutgoing(convID, sender, text string) (PersistentMessage, error) {
	convID = strings.TrimSpace(convID)
	sender = strings.TrimSpace(sender)
	if convID == "" || sender == "" || text == "" {
		return PersistentMessage{}, errors.New("im: conv_id, sender, and text are required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	k := seqKey(convID, sender)
	seq := s.data.NextSeq[k] + 1
	msg := PersistentMessage{
		MessageID: makeMessageID(convID, sender, seq),
		ConvID:    convID,
		Sender:    sender,
		Seq:       seq,
		Text:      text,
		SentAt:    time.Now().Unix(),
		Outgoing:  true,
		Attempts:  1,
	}
	s.data.NextSeq[k] = seq
	s.data.Messages[msg.MessageID] = msg
	if err := s.flushLocked(); err != nil {
		delete(s.data.Messages, msg.MessageID)
		s.data.NextSeq[k] = seq - 1
		return PersistentMessage{}, err
	}
	return msg, nil
}

// RecordIncoming inserts msg idempotently. It returns inserted=false without
// modifying disk state if a message with the same MessageID is already stored.
func (s *MessageStore) RecordIncoming(msg PersistentMessage) (bool, error) {
	msg.MessageID = strings.TrimSpace(msg.MessageID)
	msg.ConvID = strings.TrimSpace(msg.ConvID)
	msg.Sender = strings.TrimSpace(msg.Sender)
	if msg.MessageID == "" || msg.ConvID == "" || msg.Sender == "" || msg.Seq == 0 {
		return false, errors.New("im: invalid incoming message")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.data.Messages[msg.MessageID]; exists {
		return false, nil
	}
	msg.Outgoing = false
	msg.Acked = true
	if msg.AckedAt == 0 {
		msg.AckedAt = time.Now().Unix()
	}
	s.data.Messages[msg.MessageID] = msg
	if err := s.flushLocked(); err != nil {
		delete(s.data.Messages, msg.MessageID)
		return false, err
	}
	return true, nil
}

// Ack marks messageID as confirmed and persists the updated state.
func (s *MessageStore) Ack(messageID string) error {
	messageID = strings.TrimSpace(messageID)
	s.mu.Lock()
	defer s.mu.Unlock()
	msg, ok := s.data.Messages[messageID]
	if !ok {
		return fmt.Errorf("im: unknown message %q", messageID)
	}
	if msg.Acked {
		return nil
	}
	prev := msg
	msg.Acked = true
	msg.AckedAt = time.Now().Unix()
	s.data.Messages[messageID] = msg
	if err := s.flushLocked(); err != nil {
		s.data.Messages[messageID] = prev
		return err
	}
	return nil
}

// MarkAttempt increments the send attempt count for an unacknowledged message.
func (s *MessageStore) MarkAttempt(messageID string) error {
	messageID = strings.TrimSpace(messageID)
	s.mu.Lock()
	defer s.mu.Unlock()
	msg, ok := s.data.Messages[messageID]
	if !ok {
		return fmt.Errorf("im: unknown message %q", messageID)
	}
	if msg.Acked {
		return nil
	}
	prev := msg
	msg.Attempts++
	s.data.Messages[messageID] = msg
	if err := s.flushLocked(); err != nil {
		s.data.Messages[messageID] = prev
		return err
	}
	return nil
}

// PendingRetries returns unacknowledged outgoing messages whose attempt count
// is strictly below maxAttempts (or all unacked outgoing messages if maxAttempts <= 0).
func (s *MessageStore) PendingRetries(maxAttempts int) []PersistentMessage {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []PersistentMessage
	for _, m := range s.data.Messages {
		if m.Outgoing && !m.Acked && (maxAttempts <= 0 || m.Attempts < maxAttempts) {
			out = append(out, m)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Seq != out[j].Seq {
			return out[i].Seq < out[j].Seq
		}
		return out[i].MessageID < out[j].MessageID
	})
	return out
}

// Messages returns all messages for convID sorted by sequence number and ID.
func (s *MessageStore) Messages(convID string) []PersistentMessage {
	convID = strings.TrimSpace(convID)
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []PersistentMessage
	for _, m := range s.data.Messages {
		if convID == "" || m.ConvID == convID {
			out = append(out, m)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Sender != out[j].Sender {
			return out[i].Sender < out[j].Sender
		}
		if out[i].Seq != out[j].Seq {
			return out[i].Seq < out[j].Seq
		}
		return out[i].MessageID < out[j].MessageID
	})
	return out
}

// ConfirmedCount returns the number of acknowledged messages in convID.
func (s *MessageStore) ConfirmedCount(convID string) int {
	convID = strings.TrimSpace(convID)
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, m := range s.data.Messages {
		if m.Acked && (convID == "" || m.ConvID == convID) {
			n++
		}
	}
	return n
}

func (s *MessageStore) flushLocked() error {
	raw, err := json.Marshal(s.data)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(s.path), ".messages-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, s.path); err != nil {
		return err
	}
	cleanup = false
	return nil
}
