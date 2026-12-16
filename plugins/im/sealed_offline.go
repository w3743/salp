package im

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"

	"github.com/w3743/salp/pkg/identity"
)

const (
	OfflineSmallBucket = 4096
	OfflineLargeBucket = 16384
	offlineKeySize     = 32
	offlineHeaderSize  = mlkem.CiphertextSize768 + offlineKeySize
	offlineOverhead    = offlineHeaderSize + 28 + ed25519.PublicKeySize + ed25519.SignatureSize + 4
	OfflineMaxBodySize = OfflineLargeBucket - offlineOverhead
)

var errOfflineEnvelope = errors.New("im: invalid sealed offline envelope")

type OfflineContact struct {
	SigningPublicKey ed25519.PublicKey
	KEMPublicKey     []byte
	X25519PublicKey  []byte
}

func (c OfflineContact) Validate() error {
	if len(c.SigningPublicKey) != ed25519.PublicKeySize {
		return errOfflineEnvelope
	}
	if _, err := mlkem.NewEncapsulationKey768(c.KEMPublicKey); err != nil {
		return errOfflineEnvelope
	}
	pub, err := ecdh.X25519().NewPublicKey(c.X25519PublicKey)
	if err != nil {
		return errOfflineEnvelope
	}
	check, err := ecdh.X25519().NewPrivateKey(make([]byte, offlineKeySize))
	if err != nil {
		return errOfflineEnvelope
	}
	v, err := check.ECDH(pub)
	clear(v)
	if err != nil {
		return errOfflineEnvelope
	}
	return nil
}

type OfflineContext struct {
	EnvelopeID     string
	SlotID         string
	CoarseExpireAt int64
}

func OfflineContactFromIdentity(n *identity.NodeIdentity) (OfflineContact, error) {
	if n == nil {
		return OfflineContact{}, errOfflineEnvelope
	}
	pub, err := n.PublicKey()
	if err != nil {
		return OfflineContact{}, errOfflineEnvelope
	}
	kem, err := n.KEMEncapsulationKey()
	if err != nil {
		return OfflineContact{}, errOfflineEnvelope
	}
	x, err := base64.RawURLEncoding.DecodeString(n.X25519Public)
	if err != nil {
		return OfflineContact{}, errOfflineEnvelope
	}
	c := OfflineContact{pub, kem.Bytes(), x}
	return c, c.Validate()
}

func offlineAAD(c OfflineContact, ctx OfflineContext, header []byte, bucket int) ([]byte, error) {
	if ctx.CoarseExpireAt <= 0 || len(ctx.EnvelopeID) == 0 || len(ctx.EnvelopeID) > 256 || len(ctx.SlotID) == 0 || len(ctx.SlotID) > 256 {
		return nil, errOfflineEnvelope
	}
	out := []byte("salp/sealed-offline/v1")
	for _, v := range [][]byte{c.SigningPublicKey, c.KEMPublicKey, c.X25519PublicKey, []byte(ctx.EnvelopeID), []byte(ctx.SlotID), header} {
		out = binary.BigEndian.AppendUint32(out, uint32(len(v)))
		out = append(out, v...)
	}
	out = binary.BigEndian.AppendUint64(out, uint64(ctx.CoarseExpireAt))
	return binary.BigEndian.AppendUint32(out, uint32(bucket)), nil
}

func offlineAEAD(kem, x, aad []byte) (cipher.AEAD, error) {
	var ikm [64]byte
	copy(ikm[:32], kem)
	copy(ikm[32:], x)
	defer clear(ikm[:])
	h := sha256.Sum256(aad)
	key, err := hkdf.Key(sha256.New, ikm[:], h[:], "salp/sealed-offline/v1/aead", 32)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}

func offlineDigest(aad, pub, payload []byte) []byte {
	h := sha256.New()
	h.Write([]byte("salp/sealed-offline/v1/sign"))
	h.Write(aad)
	h.Write(pub)
	h.Write(payload)
	return h.Sum(nil)
}

func SealOffline(sender *identity.NodeIdentity, recipient OfflineContact, ctx OfflineContext, body []byte) ([]byte, error) {
	if sender == nil || len(body) > OfflineMaxBodySize || recipient.Validate() != nil {
		return nil, errOfflineEnvelope
	}
	priv, err := sender.PrivateKey()
	if err != nil {
		return nil, errOfflineEnvelope
	}
	defer clear(priv)
	kem, err := mlkem.NewEncapsulationKey768(recipient.KEMPublicKey)
	if err != nil {
		return nil, errOfflineEnvelope
	}
	target, err := ecdh.X25519().NewPublicKey(recipient.X25519PublicKey)
	if err != nil {
		return nil, errOfflineEnvelope
	}
	ephemeral, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	dh, err := ephemeral.ECDH(target)
	if err != nil {
		return nil, errOfflineEnvelope
	}
	defer clear(dh)
	secret, ct := kem.Encapsulate()
	defer clear(secret)
	header := append(ct, ephemeral.PublicKey().Bytes()...)
	bucket := OfflineSmallBucket
	if len(body)+offlineOverhead > bucket {
		bucket = OfflineLargeBucket
	}
	aad, err := offlineAAD(recipient, ctx, header, bucket)
	if err != nil {
		return nil, err
	}
	aead, err := offlineAEAD(secret, dh, aad)
	if err != nil {
		return nil, err
	}
	pub := priv.Public().(ed25519.PublicKey)
	cleartext := make([]byte, bucket-offlineHeaderSize-aead.Overhead())
	defer clear(cleartext)
	copy(cleartext, pub)
	start := ed25519.PublicKeySize + ed25519.SignatureSize
	binary.BigEndian.PutUint32(cleartext[start:], uint32(len(body)))
	copy(cleartext[start+4:], body)
	copy(cleartext[ed25519.PublicKeySize:], ed25519.Sign(priv, offlineDigest(aad, pub, cleartext[start:])))
	return aead.Seal(header, nil, cleartext, aad), nil
}

func OpenOffline(recipient *identity.NodeIdentity, ctx OfflineContext, ciphertext []byte) (ed25519.PublicKey, []byte, error) {
	if len(ciphertext) != OfflineSmallBucket && len(ciphertext) != OfflineLargeBucket {
		return nil, nil, errOfflineEnvelope
	}
	c, err := OfflineContactFromIdentity(recipient)
	if err != nil {
		return nil, nil, errOfflineEnvelope
	}
	header := ciphertext[:offlineHeaderSize]
	aad, err := offlineAAD(c, ctx, header, len(ciphertext))
	if err != nil {
		return nil, nil, errOfflineEnvelope
	}
	kem, err := recipient.KEMDecapsulationKey()
	if err != nil {
		return nil, nil, errOfflineEnvelope
	}
	secret, err := kem.Decapsulate(header[:mlkem.CiphertextSize768])
	if err != nil {
		return nil, nil, errOfflineEnvelope
	}
	defer clear(secret)
	raw, err := base64.RawURLEncoding.DecodeString(recipient.X25519Private)
	if err != nil {
		return nil, nil, errOfflineEnvelope
	}
	defer clear(raw)
	local, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		return nil, nil, errOfflineEnvelope
	}
	remote, err := ecdh.X25519().NewPublicKey(header[mlkem.CiphertextSize768:])
	if err != nil {
		return nil, nil, errOfflineEnvelope
	}
	dh, err := local.ECDH(remote)
	if err != nil {
		return nil, nil, errOfflineEnvelope
	}
	defer clear(dh)
	aead, err := offlineAEAD(secret, dh, aad)
	if err != nil {
		return nil, nil, errOfflineEnvelope
	}
	data, err := aead.Open(nil, nil, ciphertext[offlineHeaderSize:], aad)
	if err != nil {
		return nil, nil, errOfflineEnvelope
	}
	defer clear(data)
	start := ed25519.PublicKeySize + ed25519.SignatureSize
	pub := ed25519.PublicKey(data[:ed25519.PublicKeySize])
	if !ed25519.Verify(pub, offlineDigest(aad, pub, data[start:]), data[ed25519.PublicKeySize:start]) {
		return nil, nil, errOfflineEnvelope
	}
	length := binary.BigEndian.Uint32(data[start:])
	if length > uint32(len(data)-start-4) {
		return nil, nil, errOfflineEnvelope
	}
	return append(ed25519.PublicKey(nil), pub...), append([]byte(nil), data[start+4:start+4+int(length)]...), nil
}
