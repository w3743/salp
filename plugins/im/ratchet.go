package im

import (
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
)

const (
	// MaxRatchetSkippedKeys bounds skipped message keys per session.
	MaxRatchetSkippedKeys = 64
	// RatchetProtoVersion is the current double-ratchet wire version.
	RatchetProtoVersion = 3
)

// RatchetHeader carries Double Ratchet step metadata plus one-time PQ-hybrid
// bootstrap material.
type RatchetHeader struct {
	V        int    `json:"v"`
	DHSender string `json:"dh"`
	PN       uint32 `json:"pn"`
	N        uint32 `json:"n"`
	InitKEM  string `json:"ik,omitempty"`
	InitDH   string `json:"id,omitempty"`
}

// RatchetEnvelope holds the authenticated Double Ratchet ciphertext for 1-on-1
// DM frames.
type RatchetEnvelope struct {
	Hdr    RatchetHeader `json:"h"`
	Nonce  string        `json:"n"`
	Cipher string        `json:"c"`
}

func appendLenField(buf []byte, s string) []byte {
	var l [4]byte
	binary.BigEndian.PutUint32(l[:], uint32(len(s)))
	buf = append(buf, l[:]...)
	return append(buf, s...)
}

// KdfRoot derives a new root key and chain key from a DH output.
func KdfRoot(rk, dhOut []byte) ([]byte, []byte, error) {
	derived, err := hkdf.Key(sha256.New, dhOut, rk, "hn-dr-rk-v3", 64)
	if err != nil {
		return nil, nil, err
	}
	newRK := append([]byte(nil), derived[:32]...)
	newCK := append([]byte(nil), derived[32:64]...)
	clear(derived)
	return newRK, newCK, nil
}

// KdfChain advances a chain key and returns the next chain key and message key.
func KdfChain(ck []byte) ([]byte, []byte) {
	mac := hmac.New(sha256.New, ck)
	_, _ = mac.Write([]byte{0x01})
	mk := mac.Sum(nil)
	mac.Reset()
	_, _ = mac.Write([]byte{0x02})
	nextCK := mac.Sum(nil)
	return nextCK, mk
}

// CanonicalHeaderBytes returns the canonical ratchet header signing payload.
func CanonicalHeaderBytes(h RatchetHeader) []byte {
	buf := []byte("DRHDR3")
	var num [4]byte
	binary.BigEndian.PutUint32(num[:], uint32(h.V))
	buf = append(buf, num[:]...)
	buf = appendLenField(buf, h.DHSender)
	binary.BigEndian.PutUint32(num[:], h.PN)
	buf = append(buf, num[:]...)
	binary.BigEndian.PutUint32(num[:], h.N)
	buf = append(buf, num[:]...)
	buf = appendLenField(buf, h.InitKEM)
	buf = appendLenField(buf, h.InitDH)
	return buf
}
