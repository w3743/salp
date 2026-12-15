package im

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
)

// SealGroupPayload encrypts a group message payload with AES-GCM bound to
// groupID and epoch.
func SealGroupPayload(rawKey []byte, groupID string, epoch uint64, plain []byte) (string, error) {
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
	aad := []byte(fmt.Sprintf("GRPMSG3:%s:%d", groupID, epoch))
	ct := gcm.Seal(nonce, nonce, plain, aad)
	return base64.RawURLEncoding.EncodeToString(ct), nil
}

// OpenGroupPayload decrypts a group message payload.
func OpenGroupPayload(rawKey []byte, groupID string, epoch uint64, ctB64 string) ([]byte, error) {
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
		return nil, errors.New("short group ciphertext")
	}
	aad := []byte(fmt.Sprintf("GRPMSG3:%s:%d", groupID, epoch))
	return gcm.Open(nil, raw[:ns], raw[ns:], aad)
}

// TruncateReason limits a governance reason to 200 runes.
func TruncateReason(s string) string {
	s = strings.TrimSpace(s)
	r := []rune(s)
	if len(r) > 200 {
		return string(r[:200])
	}
	return s
}

// TruncateMsgPreview collapses whitespace and limits a message preview to 60
// runes.
func TruncateMsgPreview(text string) string {
	s := strings.Join(strings.Fields(strings.TrimSpace(text)), " ")
	runes := []rune(s)
	if len(runes) > 60 {
		return string(runes[:60]) + "…"
	}
	return s
}
