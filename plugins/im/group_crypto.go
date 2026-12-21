package im

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"strings"
)

const (
	// GroupCryptoVersion identifies GRPMSG4: AES-256-GCM bound to
	// groupID+epoch+senderPub with a per-message Ed25519 sender signature.
	GroupCryptoVersion = 4
)

// SignedGroupPayload is the GRPMSG4 wire payload for group chat messages.
// Private groups strictly require Version==4, SenderPub, and SenderSig.
// The built-in public group accepts unsigned legacy GRPMSG3 payloads only
// during transition and marks them SenderVerified=false.
type SignedGroupPayload struct {
	Version   int    `json:"v,omitempty"`
	Epoch     uint64 `json:"epoch"`
	Cipher    string `json:"cipher"`
	SenderPub string `json:"sender_pub,omitempty"`
	SentAt    int64  `json:"sent_at,omitempty"`
	SenderSig string `json:"sender_sig,omitempty"`
}

func writeHashField(h hash.Hash, s string) {
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(s)))
	_, _ = h.Write(lenBuf[:])
	_, _ = h.Write([]byte(s))
}

func writeHashUint64(h hash.Hash, v uint64) {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], v)
	_, _ = h.Write(buf[:])
}

// GroupMessageAAD returns the GRPMSG4 AES-GCM associated data binding the
// ciphertext to groupID, epoch, and canonical sender Ed25519 public key.
func GroupMessageAAD(groupID string, epoch uint64, senderPubB64 string) []byte {
	return []byte(fmt.Sprintf("GRPMSG4:%s:%d:%s", groupID, epoch, senderPubB64))
}

// GroupMessageSignDigest computes the domain-separated SHA-256 digest signed
// by the sender's Ed25519 key for a GRPMSG4 message.
func GroupMessageSignDigest(groupID string, epoch uint64, senderPubB64, ctB64 string, sentAt int64) [32]byte {
	ctHash := sha256.Sum256([]byte(ctB64))
	h := sha256.New()
	_, _ = h.Write([]byte("GRPMSG4SIG:"))
	writeHashField(h, groupID)
	writeHashUint64(h, epoch)
	writeHashField(h, senderPubB64)
	_, _ = h.Write(ctHash[:])
	writeHashUint64(h, uint64(sentAt))
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// SignGroupCipher signs a GRPMSG4 message binding groupID, epoch, senderPubB64,
// ciphertext hash, and sentAt.
func SignGroupCipher(priv ed25519.PrivateKey, groupID string, epoch uint64, senderPubB64, ctB64 string, sentAt int64) (string, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return "", errors.New("im: invalid sender private key")
	}
	pub := priv.Public().(ed25519.PublicKey)
	if base64.RawURLEncoding.EncodeToString(pub) != senderPubB64 {
		return "", errors.New("im: sender pubkey does not match private key")
	}
	digest := GroupMessageSignDigest(groupID, epoch, senderPubB64, ctB64, sentAt)
	sig := ed25519.Sign(priv, digest[:])
	return base64.RawURLEncoding.EncodeToString(sig), nil
}

// VerifyGroupCipherSig strictly validates the canonical encoding of senderPubB64
// and sigB64 and verifies the Ed25519 signature over the GRPMSG4 digest.
func VerifyGroupCipherSig(senderPubB64, sigB64, groupID string, epoch uint64, ctB64 string, sentAt int64) (ed25519.PublicKey, error) {
	if senderPubB64 == "" || sigB64 == "" {
		return nil, errors.New("im: missing group message sender signature")
	}
	pubBytes, err := base64.RawURLEncoding.DecodeString(senderPubB64)
	if err != nil || len(pubBytes) != ed25519.PublicKeySize || base64.RawURLEncoding.EncodeToString(pubBytes) != senderPubB64 {
		return nil, errors.New("im: invalid group message sender pubkey")
	}
	sigBytes, err := base64.RawURLEncoding.DecodeString(sigB64)
	if err != nil || len(sigBytes) != ed25519.SignatureSize || base64.RawURLEncoding.EncodeToString(sigBytes) != sigB64 {
		return nil, errors.New("im: invalid group message signature encoding")
	}
	digest := GroupMessageSignDigest(groupID, epoch, senderPubB64, ctB64, sentAt)
	pub := ed25519.PublicKey(pubBytes)
	if !ed25519.Verify(pub, digest[:], sigBytes) {
		return nil, errors.New("im: invalid group message sender signature")
	}
	return pub, nil
}

// SealGroupPayloadSigned encrypts plain under rawKey with GRPMSG4 AAD bound to
// (groupID, epoch, senderPub) and attaches an Ed25519 sender signature.
func SealGroupPayloadSigned(rawKey []byte, groupID string, epoch uint64, senderPriv ed25519.PrivateKey, plain []byte, sentAt int64) (SignedGroupPayload, error) {
	if len(senderPriv) != ed25519.PrivateKeySize {
		return SignedGroupPayload{}, errors.New("im: invalid sender private key")
	}
	pub := senderPriv.Public().(ed25519.PublicKey)
	senderPubB64 := base64.RawURLEncoding.EncodeToString(pub)
	block, err := aes.NewCipher(rawKey)
	if err != nil {
		return SignedGroupPayload{}, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return SignedGroupPayload{}, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return SignedGroupPayload{}, err
	}
	aad := GroupMessageAAD(groupID, epoch, senderPubB64)
	ct := gcm.Seal(nonce, nonce, plain, aad)
	ctB64 := base64.RawURLEncoding.EncodeToString(ct)
	sigB64, err := SignGroupCipher(senderPriv, groupID, epoch, senderPubB64, ctB64, sentAt)
	if err != nil {
		return SignedGroupPayload{}, err
	}
	return SignedGroupPayload{
		Version:   GroupCryptoVersion,
		Epoch:     epoch,
		Cipher:    ctB64,
		SenderPub: senderPubB64,
		SentAt:    sentAt,
		SenderSig: sigB64,
	}, nil
}

// OpenGroupPayloadSigned verifies the GRPMSG4 Ed25519 sender signature and
// decrypts the payload with AAD bound to (groupID, epoch, senderPub).
func OpenGroupPayloadSigned(rawKey []byte, groupID string, epoch uint64, msg SignedGroupPayload) ([]byte, ed25519.PublicKey, error) {
	if msg.Version != GroupCryptoVersion {
		return nil, nil, fmt.Errorf("im: unsupported group message version %d (want %d)", msg.Version, GroupCryptoVersion)
	}
	pub, err := VerifyGroupCipherSig(msg.SenderPub, msg.SenderSig, groupID, epoch, msg.Cipher, msg.SentAt)
	if err != nil {
		return nil, nil, err
	}
	raw, err := base64.RawURLEncoding.DecodeString(msg.Cipher)
	if err != nil {
		return nil, nil, err
	}
	block, err := aes.NewCipher(rawKey)
	if err != nil {
		return nil, nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nil, err
	}
	ns := gcm.NonceSize()
	if len(raw) < ns+16 {
		return nil, nil, errors.New("short group ciphertext")
	}
	aad := GroupMessageAAD(groupID, epoch, msg.SenderPub)
	plain, err := gcm.Open(nil, raw[:ns], raw[ns:], aad)
	if err != nil {
		return nil, nil, err
	}
	return plain, pub, nil
}

// GroupInviteDigestV2 computes the canonical GRPINV2 digest signed by the group
// owner. Unlike legacy GRPINV, it binds Name, OwnerPub, and EpochKey so a
// forwarding member cannot silently swap keys or rename the group.
func GroupInviteDigestV2(inv GroupInvite) [32]byte {
	h := sha256.New()
	_, _ = h.Write([]byte("GRPINV2:"))
	writeHashField(h, inv.GroupID)
	writeHashField(h, inv.Name)
	writeHashUint64(h, inv.Epoch)
	writeHashUint64(h, inv.Seq)
	writeHashField(h, inv.EventID)
	writeHashField(h, inv.OwnerPub)
	writeHashField(h, inv.TargetPub)
	writeHashField(h, inv.EpochKey)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// SignGroupInvite signs a GroupInvite with ownerPriv using the GRPINV2 domain.
func SignGroupInvite(ownerPriv ed25519.PrivateKey, inv GroupInvite) (string, error) {
	if len(ownerPriv) != ed25519.PrivateKeySize {
		return "", errors.New("im: invalid invite owner private key")
	}
	pub := ownerPriv.Public().(ed25519.PublicKey)
	if base64.RawURLEncoding.EncodeToString(pub) != inv.OwnerPub {
		return "", errors.New("im: invite owner_pub does not match signing key")
	}
	digest := GroupInviteDigestV2(inv)
	return base64.RawURLEncoding.EncodeToString(ed25519.Sign(ownerPriv, digest[:])), nil
}

// SealGroupPayload encrypts a legacy GRPMSG3 payload bound only to groupID and
// epoch (NO per-sender authentication). Production private groups must use
// SealGroupPayloadSigned (GRPMSG4); this remains only for legacy public-group
// transition compatibility and low-level unit tests.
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

// OpenGroupPayload decrypts a legacy GRPMSG3 payload (NO per-sender
// authentication). Production private groups must use OpenGroupPayloadSigned.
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
