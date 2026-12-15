//go:build linux || darwin

package sealer

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/crypto/argon2"
)

const softwareMagic = "SLP1"

// softwareSealer is the Argon2id + AES-256-GCM fallback backend used when no
// platform hardware/OS key store is available. The master key lives in
// <dir>/.sealer-key with mode 0600 unless a caller-supplied passphrase is used.
type softwareSealer struct {
	dir     string
	key     []byte
	backend string
}

func defaultSealerDir() string {
	if d, err := os.UserConfigDir(); err == nil && d != "" {
		return filepath.Join(d, "salp", "sealer")
	}
	return filepath.Join(os.TempDir(), "salp-sealer")
}

func loadSoftwareKey(cfg SealerConfig, backend string) (*softwareSealer, error) {
	dir := cfg.Dir
	if dir == "" {
		dir = defaultSealerDir()
	}
	key := cfg.Passphrase
	if len(key) == 0 {
		keyPath := filepath.Join(dir, ".sealer-key")
		raw, err := os.ReadFile(keyPath)
		if err != nil {
			if !os.IsNotExist(err) {
				return nil, err
			}
			key = make([]byte, 32)
			if _, err := rand.Read(key); err != nil {
				return nil, err
			}
			if err := atomicWriteFile(keyPath, key, 0o600); err != nil {
				return nil, err
			}
		} else {
			if len(raw) < 16 {
				return nil, fmt.Errorf("sealer: corrupt key file %s", keyPath)
			}
			key = raw
		}
	}
	cp := append([]byte(nil), key...)
	return &softwareSealer{dir: dir, key: cp, backend: backend}, nil
}

func (s *softwareSealer) BackendName() string { return s.backend }

func (s *softwareSealer) deriveKey(label string) []byte {
	salt := sha256.New()
	salt.Write([]byte("salp-sealer-salt:"))
	salt.Write(s.key)
	salt.Write([]byte(":"))
	salt.Write([]byte(label))
	return argon2.IDKey(s.key, salt.Sum(nil), 3, 64*1024, 4, 32)
}

func (s *softwareSealer) Seal(ctx context.Context, label string, plaintext []byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(plaintext) == 0 {
		return nil, ErrEmptyPlaintext
	}
	key := s.deriveKey(label)
	defer clear(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	aad := sha256.Sum256([]byte("salp-sealer-aad:" + label))
	ct := gcm.Seal(nil, nonce, plaintext, aad[:])
	out := make([]byte, 0, len(softwareMagic)+len(nonce)+len(ct))
	out = append(out, []byte(softwareMagic)...)
	out = append(out, nonce...)
	out = append(out, ct...)
	return out, nil
}

func (s *softwareSealer) Unseal(ctx context.Context, label string, ciphertext []byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(ciphertext) == 0 {
		return nil, ErrEmptyCiphertext
	}
	if len(ciphertext) < len(softwareMagic)+12+16 || string(ciphertext[:len(softwareMagic)]) != softwareMagic {
		return nil, ErrLabelMismatch
	}
	key := s.deriveKey(label)
	defer clear(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := ciphertext[len(softwareMagic) : len(softwareMagic)+12]
	ct := ciphertext[len(softwareMagic)+12:]
	aad := sha256.Sum256([]byte("salp-sealer-aad:" + label))
	plain, err := gcm.Open(nil, nonce, ct, aad[:])
	if err != nil {
		return nil, ErrLabelMismatch
	}
	return plain, nil
}
