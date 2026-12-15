package im

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"
)

// NoisePattern identifies a supported Noise Protocol Framework handshake.
type NoisePattern string

const (
	NoisePatternXX NoisePattern = "Noise_XX_25519_AESGCM_SHA256"
	NoisePatternIK NoisePattern = "Noise_IK_25519_AESGCM_SHA256"
)

// NoiseCipherState implements the Noise CipherState (AES-256-GCM, 64-bit counter).
type NoiseCipherState struct {
	mu     sync.Mutex
	key    [32]byte
	nonce  uint64
	hasKey bool
}

func (c *NoiseCipherState) initializeKey(k []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(k) == 32 {
		copy(c.key[:], k)
		c.hasKey = true
	} else {
		clear(c.key[:])
		c.hasKey = false
	}
	c.nonce = 0
}

func (c *NoiseCipherState) HasKey() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.hasKey
}

func (c *NoiseCipherState) Zero() {
	c.mu.Lock()
	defer c.mu.Unlock()
	clear(c.key[:])
	c.nonce = 0
	c.hasKey = false
}

func noiseNonceBytes(n uint64) []byte {
	var nonce [12]byte
	binary.BigEndian.PutUint64(nonce[4:], n)
	return nonce[:]
}

// EncryptWithAd encrypts plaintext with associated data and advances the nonce.
func (c *NoiseCipherState) EncryptWithAd(ad, plaintext []byte) ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.hasKey {
		return append([]byte(nil), plaintext...), nil
	}
	if c.nonce == ^uint64(0) {
		return nil, errors.New("im/noise: nonce exhausted")
	}
	block, err := aes.NewCipher(c.key[:])
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	ct := gcm.Seal(nil, noiseNonceBytes(c.nonce), plaintext, ad)
	c.nonce++
	return ct, nil
}

// DecryptWithAd decrypts ciphertext with associated data and advances the nonce.
func (c *NoiseCipherState) DecryptWithAd(ad, ciphertext []byte) ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.hasKey {
		return append([]byte(nil), ciphertext...), nil
	}
	if c.nonce == ^uint64(0) {
		return nil, errors.New("im/noise: nonce exhausted")
	}
	block, err := aes.NewCipher(c.key[:])
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	pt, err := gcm.Open(nil, noiseNonceBytes(c.nonce), ciphertext, ad)
	if err != nil {
		return nil, err
	}
	c.nonce++
	return pt, nil
}

type noiseSymmetricState struct {
	cs NoiseCipherState
	ck [32]byte
	h  [32]byte
}

func newNoiseSymmetricState(protocolName string) *noiseSymmetricState {
	ss := &noiseSymmetricState{}
	nameBytes := []byte(protocolName)
	if len(nameBytes) <= 32 {
		copy(ss.h[:], nameBytes)
	} else {
		ss.h = sha256.Sum256(nameBytes)
	}
	ss.ck = ss.h
	return ss
}

func (ss *noiseSymmetricState) mixHash(data []byte) {
	h := sha256.New()
	_, _ = h.Write(ss.h[:])
	_, _ = h.Write(data)
	copy(ss.h[:], h.Sum(nil))
}

func noiseHKDF2(ck, ikm []byte) (out1, out2 []byte, err error) {
	prk, err := hkdf.Extract(sha256.New, ikm, ck)
	if err != nil {
		return nil, nil, err
	}
	defer clear(prk)
	t1, err := hkdf.Expand(sha256.New, prk, "", 64)
	if err != nil {
		return nil, nil, err
	}
	defer clear(t1)
	return append([]byte(nil), t1[:32]...), append([]byte(nil), t1[32:64]...), nil
}

func (ss *noiseSymmetricState) mixKey(ikm []byte) error {
	ck, tempK, err := noiseHKDF2(ss.ck[:], ikm)
	if err != nil {
		return err
	}
	defer clear(tempK)
	copy(ss.ck[:], ck)
	clear(ck)
	ss.cs.initializeKey(tempK)
	return nil
}

func (ss *noiseSymmetricState) encryptAndHash(plaintext []byte) ([]byte, error) {
	ct, err := ss.cs.EncryptWithAd(ss.h[:], plaintext)
	if err != nil {
		return nil, err
	}
	ss.mixHash(ct)
	return ct, nil
}

func (ss *noiseSymmetricState) decryptAndHash(ciphertext []byte) ([]byte, error) {
	pt, err := ss.cs.DecryptWithAd(ss.h[:], ciphertext)
	if err != nil {
		return nil, err
	}
	ss.mixHash(ciphertext)
	return pt, nil
}

func (ss *noiseSymmetricState) split() (*NoiseCipherState, *NoiseCipherState, error) {
	k1, k2, err := noiseHKDF2(ss.ck[:], nil)
	if err != nil {
		return nil, nil, err
	}
	defer clear(k1)
	defer clear(k2)
	c1 := &NoiseCipherState{}
	c1.initializeKey(k1)
	c2 := &NoiseCipherState{}
	c2.initializeKey(k2)
	clear(ss.ck[:])
	ss.cs.Zero()
	return c1, c2, nil
}

// NoiseSession holds the post-handshake bidirectional AES-256-GCM transport
// cipher states and transcript hash binding.
type NoiseSession struct {
	Pattern       NoisePattern
	HandshakeHash [32]byte
	RemoteStatic  []byte
	Send          *NoiseCipherState
	Recv          *NoiseCipherState
}

// Seal encrypts an application message under the Noise transport send state.
func (s *NoiseSession) Seal(plaintext []byte) ([]byte, error) {
	if s == nil || s.Send == nil {
		return nil, errors.New("im/noise: nil session")
	}
	return s.Send.EncryptWithAd(nil, plaintext)
}

// Open decrypts an application message under the Noise transport receive state.
func (s *NoiseSession) Open(ciphertext []byte) ([]byte, error) {
	if s == nil || s.Recv == nil {
		return nil, errors.New("im/noise: nil session")
	}
	return s.Recv.DecryptWithAd(nil, ciphertext)
}

// Zero clears session keys from memory.
func (s *NoiseSession) Zero() {
	if s == nil {
		return
	}
	if s.Send != nil {
		s.Send.Zero()
	}
	if s.Recv != nil {
		s.Recv.Zero()
	}
	clear(s.HandshakeHash[:])
}

// NoiseHandshake drives a Noise_XX or Noise_IK handshake bound to a Salp
// prologue (for example the caller's AdmissionCert / Ed25519 identity).
type NoiseHandshake struct {
	pattern   NoisePattern
	initiator bool
	ss        *noiseSymmetricState
	s         *ecdh.PrivateKey
	e         *ecdh.PrivateKey
	rs        *ecdh.PublicKey
	re        *ecdh.PublicKey
	step      int
}

// NewNoiseHandshake creates a Noise_XX or Noise_IK handshake state.
// For NoisePatternIK as initiator, remoteStatic must be the responder's X25519
// public key.
func NewNoiseHandshake(pattern NoisePattern, initiator bool, localStatic *ecdh.PrivateKey, remoteStatic *ecdh.PublicKey, prologue []byte) (*NoiseHandshake, error) {
	if pattern != NoisePatternXX && pattern != NoisePatternIK {
		return nil, fmt.Errorf("im/noise: unsupported pattern %q", pattern)
	}
	if localStatic == nil {
		return nil, errors.New("im/noise: nil local static key")
	}
	if pattern == NoisePatternIK && initiator && remoteStatic == nil {
		return nil, errors.New("im/noise: IK initiator requires remote static key")
	}
	ss := newNoiseSymmetricState(string(pattern))
	ss.mixHash(prologue)
	if pattern == NoisePatternIK {
		if initiator {
			ss.mixHash(remoteStatic.Bytes())
		} else {
			ss.mixHash(localStatic.PublicKey().Bytes())
		}
	}
	return &NoiseHandshake{
		pattern:   pattern,
		initiator: initiator,
		ss:        ss,
		s:         localStatic,
		rs:        remoteStatic,
	}, nil
}

// WriteMessage constructs the next handshake message. When complete is true,
// session is populated and ready for transport encryption.
func (h *NoiseHandshake) WriteMessage(payload []byte) (msg []byte, session *NoiseSession, complete bool, err error) {
	eph, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, false, err
	}
	switch h.pattern {
	case NoisePatternXX:
		switch {
		case h.initiator && h.step == 0:
			// -> e
			h.e = eph
			epk := h.e.PublicKey().Bytes()
			h.ss.mixHash(epk)
			ct, err := h.ss.encryptAndHash(payload)
			if err != nil {
				return nil, nil, false, err
			}
			h.step = 1
			return append(append([]byte(nil), epk...), ct...), nil, false, nil
		case !h.initiator && h.step == 1:
			// <- e, ee, s, es
			h.e = eph
			epk := h.e.PublicKey().Bytes()
			h.ss.mixHash(epk)
			dhEE, err := h.e.ECDH(h.re)
			if err != nil {
				return nil, nil, false, err
			}
			defer clear(dhEE)
			if err := h.ss.mixKey(dhEE); err != nil {
				return nil, nil, false, err
			}
			encS, err := h.ss.encryptAndHash(h.s.PublicKey().Bytes())
			if err != nil {
				return nil, nil, false, err
			}
			dhES, err := h.s.ECDH(h.re)
			if err != nil {
				return nil, nil, false, err
			}
			defer clear(dhES)
			if err := h.ss.mixKey(dhES); err != nil {
				return nil, nil, false, err
			}
			ct, err := h.ss.encryptAndHash(payload)
			if err != nil {
				return nil, nil, false, err
			}
			h.step = 2
			out := make([]byte, 0, len(epk)+len(encS)+len(ct))
			out = append(out, epk...)
			out = append(out, encS...)
			out = append(out, ct...)
			return out, nil, false, nil
		case h.initiator && h.step == 2:
			// -> s, se
			encS, err := h.ss.encryptAndHash(h.s.PublicKey().Bytes())
			if err != nil {
				return nil, nil, false, err
			}
			dhSE, err := h.s.ECDH(h.re)
			if err != nil {
				return nil, nil, false, err
			}
			defer clear(dhSE)
			if err := h.ss.mixKey(dhSE); err != nil {
				return nil, nil, false, err
			}
			ct, err := h.ss.encryptAndHash(payload)
			if err != nil {
				return nil, nil, false, err
			}
			c1, c2, err := h.ss.split()
			if err != nil {
				return nil, nil, false, err
			}
			h.step = 3
			sess := &NoiseSession{
				Pattern: h.pattern, HandshakeHash: h.ss.h,
				RemoteStatic: append([]byte(nil), h.rs.Bytes()...),
				Send:         c1, Recv: c2,
			}
			return append(encS, ct...), sess, true, nil
		}
	case NoisePatternIK:
		switch {
		case h.initiator && h.step == 0:
			// -> e, es, s, ss
			h.e = eph
			epk := h.e.PublicKey().Bytes()
			h.ss.mixHash(epk)
			dhES, err := h.e.ECDH(h.rs)
			if err != nil {
				return nil, nil, false, err
			}
			defer clear(dhES)
			if err := h.ss.mixKey(dhES); err != nil {
				return nil, nil, false, err
			}
			encS, err := h.ss.encryptAndHash(h.s.PublicKey().Bytes())
			if err != nil {
				return nil, nil, false, err
			}
			dhSS, err := h.s.ECDH(h.rs)
			if err != nil {
				return nil, nil, false, err
			}
			defer clear(dhSS)
			if err := h.ss.mixKey(dhSS); err != nil {
				return nil, nil, false, err
			}
			ct, err := h.ss.encryptAndHash(payload)
			if err != nil {
				return nil, nil, false, err
			}
			h.step = 1
			out := make([]byte, 0, len(epk)+len(encS)+len(ct))
			out = append(out, epk...)
			out = append(out, encS...)
			out = append(out, ct...)
			return out, nil, false, nil
		case !h.initiator && h.step == 1:
			// <- e, ee, se
			h.e = eph
			epk := h.e.PublicKey().Bytes()
			h.ss.mixHash(epk)
			dhEE, err := h.e.ECDH(h.re)
			if err != nil {
				return nil, nil, false, err
			}
			defer clear(dhEE)
			if err := h.ss.mixKey(dhEE); err != nil {
				return nil, nil, false, err
			}
			dhSE, err := h.e.ECDH(h.rs)
			if err != nil {
				return nil, nil, false, err
			}
			defer clear(dhSE)
			if err := h.ss.mixKey(dhSE); err != nil {
				return nil, nil, false, err
			}
			ct, err := h.ss.encryptAndHash(payload)
			if err != nil {
				return nil, nil, false, err
			}
			c1, c2, err := h.ss.split()
			if err != nil {
				return nil, nil, false, err
			}
			h.step = 2
			sess := &NoiseSession{
				Pattern: h.pattern, HandshakeHash: h.ss.h,
				RemoteStatic: append([]byte(nil), h.rs.Bytes()...),
				Send:         c2, Recv: c1,
			}
			return append(append([]byte(nil), epk...), ct...), sess, true, nil
		}
	}
	return nil, nil, false, fmt.Errorf("im/noise: invalid write state pattern=%s initiator=%v step=%d", h.pattern, h.initiator, h.step)
}

// ReadMessage processes an incoming handshake message and returns its payload.
func (h *NoiseHandshake) ReadMessage(msg []byte) (payload []byte, session *NoiseSession, complete bool, err error) {
	switch h.pattern {
	case NoisePatternXX:
		switch {
		case !h.initiator && h.step == 0:
			// -> e
			if len(msg) < 32 {
				return nil, nil, false, errors.New("im/noise: short XX msg1")
			}
			re, err := ecdh.X25519().NewPublicKey(msg[:32])
			if err != nil {
				return nil, nil, false, err
			}
			h.re = re
			h.ss.mixHash(msg[:32])
			pt, err := h.ss.decryptAndHash(msg[32:])
			if err != nil {
				return nil, nil, false, err
			}
			h.step = 1
			return pt, nil, false, nil
		case h.initiator && h.step == 1:
			// <- e, ee, s, es
			if len(msg) < 32+48 {
				return nil, nil, false, errors.New("im/noise: short XX msg2")
			}
			re, err := ecdh.X25519().NewPublicKey(msg[:32])
			if err != nil {
				return nil, nil, false, err
			}
			h.re = re
			h.ss.mixHash(msg[:32])
			dhEE, err := h.e.ECDH(h.re)
			if err != nil {
				return nil, nil, false, err
			}
			defer clear(dhEE)
			if err := h.ss.mixKey(dhEE); err != nil {
				return nil, nil, false, err
			}
			rsBytes, err := h.ss.decryptAndHash(msg[32 : 32+48])
			if err != nil {
				return nil, nil, false, err
			}
			rs, err := ecdh.X25519().NewPublicKey(rsBytes)
			if err != nil {
				return nil, nil, false, err
			}
			h.rs = rs
			dhES, err := h.e.ECDH(h.rs)
			if err != nil {
				return nil, nil, false, err
			}
			defer clear(dhES)
			if err := h.ss.mixKey(dhES); err != nil {
				return nil, nil, false, err
			}
			pt, err := h.ss.decryptAndHash(msg[32+48:])
			if err != nil {
				return nil, nil, false, err
			}
			h.step = 2
			return pt, nil, false, nil
		case !h.initiator && h.step == 2:
			// -> s, se
			if len(msg) < 48 {
				return nil, nil, false, errors.New("im/noise: short XX msg3")
			}
			rsBytes, err := h.ss.decryptAndHash(msg[:48])
			if err != nil {
				return nil, nil, false, err
			}
			rs, err := ecdh.X25519().NewPublicKey(rsBytes)
			if err != nil {
				return nil, nil, false, err
			}
			h.rs = rs
			dhSE, err := h.e.ECDH(h.rs)
			if err != nil {
				return nil, nil, false, err
			}
			defer clear(dhSE)
			if err := h.ss.mixKey(dhSE); err != nil {
				return nil, nil, false, err
			}
			pt, err := h.ss.decryptAndHash(msg[48:])
			if err != nil {
				return nil, nil, false, err
			}
			c1, c2, err := h.ss.split()
			if err != nil {
				return nil, nil, false, err
			}
			h.step = 3
			sess := &NoiseSession{
				Pattern: h.pattern, HandshakeHash: h.ss.h,
				RemoteStatic: append([]byte(nil), h.rs.Bytes()...),
				Send:         c2, Recv: c1,
			}
			return pt, sess, true, nil
		}
	case NoisePatternIK:
		switch {
		case !h.initiator && h.step == 0:
			// -> e, es, s, ss
			if len(msg) < 32+48 {
				return nil, nil, false, errors.New("im/noise: short IK msg1")
			}
			re, err := ecdh.X25519().NewPublicKey(msg[:32])
			if err != nil {
				return nil, nil, false, err
			}
			h.re = re
			h.ss.mixHash(msg[:32])
			dhES, err := h.s.ECDH(h.re)
			if err != nil {
				return nil, nil, false, err
			}
			defer clear(dhES)
			if err := h.ss.mixKey(dhES); err != nil {
				return nil, nil, false, err
			}
			rsBytes, err := h.ss.decryptAndHash(msg[32 : 32+48])
			if err != nil {
				return nil, nil, false, err
			}
			rs, err := ecdh.X25519().NewPublicKey(rsBytes)
			if err != nil {
				return nil, nil, false, err
			}
			h.rs = rs
			dhSS, err := h.s.ECDH(h.rs)
			if err != nil {
				return nil, nil, false, err
			}
			defer clear(dhSS)
			if err := h.ss.mixKey(dhSS); err != nil {
				return nil, nil, false, err
			}
			pt, err := h.ss.decryptAndHash(msg[32+48:])
			if err != nil {
				return nil, nil, false, err
			}
			h.step = 1
			return pt, nil, false, nil
		case h.initiator && h.step == 1:
			// <- e, ee, se
			if len(msg) < 32 {
				return nil, nil, false, errors.New("im/noise: short IK msg2")
			}
			re, err := ecdh.X25519().NewPublicKey(msg[:32])
			if err != nil {
				return nil, nil, false, err
			}
			h.re = re
			h.ss.mixHash(msg[:32])
			dhEE, err := h.e.ECDH(h.re)
			if err != nil {
				return nil, nil, false, err
			}
			defer clear(dhEE)
			if err := h.ss.mixKey(dhEE); err != nil {
				return nil, nil, false, err
			}
			dhSE, err := h.s.ECDH(h.re)
			if err != nil {
				return nil, nil, false, err
			}
			defer clear(dhSE)
			if err := h.ss.mixKey(dhSE); err != nil {
				return nil, nil, false, err
			}
			pt, err := h.ss.decryptAndHash(msg[32:])
			if err != nil {
				return nil, nil, false, err
			}
			c1, c2, err := h.ss.split()
			if err != nil {
				return nil, nil, false, err
			}
			h.step = 2
			sess := &NoiseSession{
				Pattern: h.pattern, HandshakeHash: h.ss.h,
				RemoteStatic: append([]byte(nil), h.rs.Bytes()...),
				Send:         c1, Recv: c2,
			}
			return pt, sess, true, nil
		}
	}
	return nil, nil, false, fmt.Errorf("im/noise: invalid read state pattern=%s initiator=%v step=%d", h.pattern, h.initiator, h.step)
}
