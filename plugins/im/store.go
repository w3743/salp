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

const (
	messageStoreFile = "messages.json"
	groupStoreFile   = "groups.json"
	mediaStoreDir    = "media"
)

// PersistentMessage is a sequenced, deduplicated, ACK-tracked chat message
// persisted to disk so confirmed messages survive restarts with zero loss or
// duplication.
type PersistentMessage struct {
	MessageID      string           `json:"message_id"`
	ConvID         string           `json:"conv_id"`
	Sender         string           `json:"sender"`
	SenderPub      string           `json:"sender_pub,omitempty"`
	SenderVerified bool             `json:"sender_verified,omitempty"`
	Seq            uint64           `json:"seq"`
	Text           string           `json:"text"`
	Image          *ImageAttachment `json:"image,omitempty"`
	SentAt         int64            `json:"sent_at"`
	Outgoing       bool             `json:"outgoing,omitempty"`
	Acked          bool             `json:"acked,omitempty"`
	AckedAt        int64            `json:"acked_at,omitempty"`
	Attempts       int              `json:"attempts,omitempty"`
}

type persistedGroup struct {
	GroupID   string   `json:"group_id"`
	Name      string   `json:"name"`
	OwnerID   string   `json:"owner_id"`
	Epoch     uint64   `json:"epoch"`
	Seq       uint64   `json:"seq"`
	EpochKey  string   `json:"epoch_key"`
	Members   []string `json:"members"`
	CreatedAt int64    `json:"created_at"`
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
	return s.RecordOutgoingWithImage(convID, sender, text, nil)
}

// RecordOutgoingWithImage persists an outgoing message that may contain text,
// an image attachment, or both.
func (s *MessageStore) RecordOutgoingWithImage(convID, sender, text string, img *ImageAttachment) (PersistentMessage, error) {
	return s.RecordOutgoingGroup(convID, sender, "", false, text, img)
}

// RecordOutgoingGroup persists an outgoing group message along with optional
// sender key verification metadata.
func (s *MessageStore) RecordOutgoingGroup(convID, sender, senderPub string, senderVerified bool, text string, img *ImageAttachment) (PersistentMessage, error) {
	convID = strings.TrimSpace(convID)
	sender = strings.TrimSpace(sender)
	if convID == "" || sender == "" || (text == "" && img == nil) {
		return PersistentMessage{}, errors.New("im: conv_id, sender, and text or image are required")
	}
	var imgCopy *ImageAttachment
	if img != nil {
		c := *img
		c.DataB64 = ""
		imgCopy = &c
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	k := seqKey(convID, sender)
	seq := s.data.NextSeq[k] + 1
	msg := PersistentMessage{
		MessageID:      makeMessageID(convID, sender, seq),
		ConvID:         convID,
		Sender:         sender,
		SenderPub:      senderPub,
		SenderVerified: senderVerified,
		Seq:            seq,
		Text:           text,
		Image:          imgCopy,
		SentAt:         time.Now().Unix(),
		Outgoing:       true,
		Attempts:       1,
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
	if msg.MessageID == "" || msg.ConvID == "" || msg.Sender == "" || msg.Seq == 0 || (msg.Text == "" && msg.Image == nil) {
		return false, errors.New("im: invalid incoming message")
	}
	if msg.Image != nil {
		c := *msg.Image
		c.DataB64 = ""
		msg.Image = &c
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

// Messages returns all messages for convID sorted chronologically (SentAt, Seq, MessageID).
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
		if out[i].SentAt != out[j].SentAt {
			return out[i].SentAt < out[j].SentAt
		}
		if out[i].Seq != out[j].Seq {
			return out[i].Seq < out[j].Seq
		}
		return out[i].MessageID < out[j].MessageID
	})
	return out
}

func (s *MessageStore) mediaDir() string {
	return filepath.Join(filepath.Dir(s.path), mediaStoreDir)
}

// SaveMedia atomically writes validated image bytes under <dir>/media/<id>.
func (s *MessageStore) SaveMedia(id string, data []byte) error {
	if !isValidMediaID(id) {
		return errors.New("im: invalid media id")
	}
	if len(data) == 0 || len(data) > MaxImageBytes {
		return errors.New("im: invalid media size")
	}
	dir := s.mediaDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	dst := filepath.Join(dir, id)
	if _, err := os.Stat(dst); err == nil {
		return nil
	}
	return atomicWriteFile(dst, data, 0o600)
}

// LoadMedia reads media bytes stored under <dir>/media/<id>.
func (s *MessageStore) LoadMedia(id string) ([]byte, error) {
	if !isValidMediaID(id) {
		return nil, errors.New("im: invalid media id")
	}
	return os.ReadFile(filepath.Join(s.mediaDir(), id))
}

// MediaPath returns the on-disk path for id if it exists and is valid.
func (s *MessageStore) MediaPath(id string) (string, error) {
	if !isValidMediaID(id) {
		return "", errors.New("im: invalid media id")
	}
	p := filepath.Join(s.mediaDir(), id)
	if _, err := os.Stat(p); err != nil {
		return "", err
	}
	return p, nil
}

// SaveGroups atomically persists private group metadata alongside messages.json.
func (s *MessageStore) SaveGroups(groups []persistedGroup) error {
	raw, err := json.Marshal(groups)
	if err != nil {
		return err
	}
	return atomicWriteFile(filepath.Join(filepath.Dir(s.path), groupStoreFile), raw, 0o600)
}

// LoadGroups loads persisted private group metadata if present.
func (s *MessageStore) LoadGroups() ([]persistedGroup, error) {
	raw, err := os.ReadFile(filepath.Join(filepath.Dir(s.path), groupStoreFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []persistedGroup
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("im: corrupt group store: %w", err)
	}
	return out, nil
}

func atomicWriteFile(path string, raw []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".im-*.tmp")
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
	if err := tmp.Chmod(mode); err != nil {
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
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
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
	return atomicWriteFile(s.path, raw, 0o600)
}
