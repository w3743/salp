package voice

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
)

const (
	VoiceCBRBucketBytes = 1024
	VoiceCBRBucketLarge = 4096
	MaxVoiceFrameBytes  = 60 * 1024
	MaxVoiceRingFrames  = 128
)

// VoiceParticipant describes a member of a voice room.
type VoiceParticipant struct {
	SignPub     string `json:"sign_pub"`
	Alias       string `json:"alias"`
	Role        string `json:"role"`
	Muted       bool   `json:"muted"`
	ServerMuted bool   `json:"server_muted"`
	JoinedAt    int64  `json:"joined_at"`
	LastActive  int64  `json:"last_active"`
}

// VoiceFrame is an encrypted voice frame carried over the official voice
// protocol.
type VoiceFrame struct {
	Seq        uint64 `json:"seq"`
	GroupID    string `json:"group_id"`
	SenderPub  string `json:"sender_pub"`
	SenderName string `json:"sender_name"`
	// SenderPubKey carries the signer's Ed25519 public key (base64 RawURL)
	// when SenderPub is an opaque identifier (production peerID is a hash of
	// the key and cannot be inverted). Optional: legacy frames omit it.
	SenderPubKey string `json:"sender_pub_key,omitempty"`
	// KeyEpoch is the group key epoch the frame was sealed under. It is
	// monotonic per group (MLS rotations increment it; invites reject
	// rollback), so under SALP_VOICE_STRICT_REPLAY=1 a frame carrying an
	// older epoch than the sender's latest is refused as a replay.
	KeyEpoch   uint64 `json:"key_epoch"`
	CipherB64  string `json:"cipher"`
	BucketSize int    `json:"bucket_size"`
	// Timestamp is the sender's unix-seconds clock. Zero skips the
	// replay-window skew check (unset-timestamp tolerance, REPORT-4 F8);
	// the strict nonce/seq replay gates still apply.
	Timestamp int64  `json:"ts"`
	SigB64    string `json:"sig,omitempty"`
	// Nonce is an optional per-frame random value. Under
	// SALP_VOICE_STRICT_REPLAY=1 a repeated nonce within a room is rejected
	// (defense against same-window duplicates monotonic seq cannot catch).
	Nonce string `json:"nonce,omitempty"`
}

// VoiceDecodedFrame is a decrypted voice frame.
type VoiceDecodedFrame struct {
	Seq        uint64 `json:"seq"`
	GroupID    string `json:"group_id"`
	SenderPub  string `json:"sender_pub"`
	SenderName string `json:"sender_name"`
	AudioB64   string `json:"audio_b64"`
	MimeType   string `json:"mime_type,omitempty"`
	BucketSize int    `json:"bucket_size"`
	Timestamp  int64  `json:"ts"`
}

// VoiceRoomView is the client-facing view of a voice room.
type VoiceRoomView struct {
	GroupID      string             `json:"group_id"`
	Joined       bool               `json:"joined"`
	MyMuted      bool               `json:"my_muted"`
	ServerMuted  bool               `json:"server_muted"`
	Participants []VoiceParticipant `json:"participants"`
	LatestSeq    uint64             `json:"latest_seq"`
}

// SanitizeMimeType normalises an audio MIME type to the supported whitelist.
func SanitizeMimeType(mimeType string) string {
	m := strings.ToLower(strings.TrimSpace(mimeType))
	if idx := strings.Index(m, ";"); idx >= 0 {
		m = strings.TrimSpace(m[:idx])
	}
	switch m {
	case "audio/webm", "audio/ogg", "audio/wav":
		return m
	default:
		return "audio/webm"
	}
}

// RoleRank returns the privilege rank of a voice role.
func RoleRank(role string) int {
	switch strings.ToLower(strings.TrimSpace(role)) {
	case "root":
		return 4
	case "owner":
		return 3
	case "admin":
		return 2
	case "member":
		return 1
	default:
		return 0
	}
}

// AAD builds the AEAD associated data for a voice payload.
func AAD(groupID string, epoch, seq uint64, senderPub string, sentAt int64) []byte {
	return []byte(fmt.Sprintf("GVOICE2:%s:%d:%d:%s:%d", groupID, epoch, seq, senderPub, sentAt))
}

func appendLenField(buf []byte, s string) []byte {
	var l [4]byte
	binary.BigEndian.PutUint32(l[:], uint32(len(s)))
	buf = append(buf, l[:]...)
	return append(buf, s...)
}

// voiceFrameMaxSkewSeconds bounds the accepted timestamp drift for anti-replay.
const voiceFrameMaxSkewSeconds = 600

// CanonicalFrameBytes returns the canonical frame signing payload.
func CanonicalFrameBytes(f VoiceFrame) []byte {
	buf := []byte("VFRM2")
	var num [8]byte
	buf = appendLenField(buf, f.GroupID)
	binary.BigEndian.PutUint64(num[:], f.KeyEpoch)
	buf = append(buf, num[:]...)
	binary.BigEndian.PutUint64(num[:], f.Seq)
	buf = append(buf, num[:]...)
	buf = appendLenField(buf, f.SenderPub)
	binary.BigEndian.PutUint64(num[:], uint64(f.Timestamp))
	buf = append(buf, num[:]...)
	buf = appendLenField(buf, f.CipherB64)
	return buf
}

// PadCBR pads an audio payload into a constant-bitrate bucket.
func PadCBR(mimeType string, audio []byte) ([]byte, int, error) {
	mimeBytes := []byte(SanitizeMimeType(mimeType))
	payloadLen := 1 + len(mimeBytes) + len(audio)
	totalNeeded := 4 + payloadLen
	bucket := VoiceCBRBucketBytes
	if totalNeeded > VoiceCBRBucketBytes {
		if totalNeeded <= VoiceCBRBucketLarge {
			bucket = VoiceCBRBucketLarge
		} else {
			bucket = ((totalNeeded + VoiceCBRBucketLarge - 1) / VoiceCBRBucketLarge) * VoiceCBRBucketLarge
		}
	}
	buf := make([]byte, bucket)
	binary.BigEndian.PutUint32(buf[:4], uint32(payloadLen))
	buf[4] = byte(len(mimeBytes))
	copy(buf[5:5+len(mimeBytes)], mimeBytes)
	copy(buf[5+len(mimeBytes):5+len(mimeBytes)+len(audio)], audio)
	if padStart := 4 + payloadLen; padStart < bucket {
		if _, err := rand.Read(buf[padStart:]); err != nil {
			return nil, 0, err
		}
	}
	return buf, bucket, nil
}

// UnpadCBR extracts the MIME type and audio bytes from a CBR frame.
func UnpadCBR(padded []byte) (string, []byte, error) {
	if len(padded) < 5 {
		return "", nil, errors.New("short voice frame")
	}
	payloadLen := int(binary.BigEndian.Uint32(padded[:4]))
	if payloadLen < 1 || 4+payloadLen > len(padded) {
		return "", nil, errors.New("corrupt voice frame length")
	}
	mimeLen := int(padded[4])
	if 1+mimeLen > payloadLen {
		return "", nil, errors.New("corrupt voice mime header")
	}
	mimeType := string(padded[5 : 5+mimeLen])
	audio := make([]byte, payloadLen-1-mimeLen)
	copy(audio, padded[5+mimeLen:4+payloadLen])
	return mimeType, audio, nil
}

// SealPayload encrypts a padded voice payload with AES-GCM.
func SealPayload(rawKey []byte, groupID string, epoch, seq uint64, senderPub string, sentAt int64, padded []byte) (string, error) {
	block, err := aes.NewCipher(rawKey)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	aad := AAD(groupID, epoch, seq, senderPub, sentAt)
	ct := gcm.Seal(nonce, nonce, padded, aad)
	return base64.RawURLEncoding.EncodeToString(ct), nil
}

// OpenPayload decrypts a sealed voice payload.
func OpenPayload(rawKey []byte, groupID string, epoch, seq uint64, senderPub string, sentAt int64, ctB64 string) ([]byte, error) {
	raw, err := base64.RawURLEncoding.DecodeString(ctB64)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(rawKey)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	ns := gcm.NonceSize()
	if len(raw) < ns+16 {
		return nil, errors.New("short voice ciphertext")
	}
	aad := AAD(groupID, epoch, seq, senderPub, sentAt)
	return gcm.Open(nil, raw[:ns], raw[ns:], aad)
}
