// Package sealer provides a cross-platform local secret sealing abstraction.
//
// Each platform implementation binds sealed bytes to the local machine/user
// where possible (Windows DPAPI/CNG-TPM, Linux TPM2/systemd-creds or an
// Argon2id-protected key file, macOS Keychain). Labels are bound into the
// authenticated encryption so a sealed value cannot be replayed under a
// different purpose label.
package sealer

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

// ErrEmptyPlaintext is returned when Seal is called with no data.
var ErrEmptyPlaintext = errors.New("sealer: empty plaintext")

// ErrEmptyCiphertext is returned when Unseal is called with no data.
var ErrEmptyCiphertext = errors.New("sealer: empty ciphertext")

// ErrLabelMismatch is returned when a sealed value was produced for a
// different label than the one supplied to Unseal.
var ErrLabelMismatch = errors.New("sealer: label mismatch or tampered ciphertext")

// ErrHardwareKeyRequired is returned when the caller demands hardware-backed
// sealing but no usable hardware backend is present.
var ErrHardwareKeyRequired = errors.New("sealer: hardware key backend unavailable")

// Sealer seals and unseals local secrets.
type Sealer interface {
	Seal(ctx context.Context, label string, plaintext []byte) ([]byte, error)
	Unseal(ctx context.Context, label string, ciphertext []byte) ([]byte, error)
	BackendName() string
}

// SealerConfig configures the platform sealer.
type SealerConfig struct {
	// Dir is the directory used for fallback key material. When empty the
	// platform default user configuration directory is used.
	Dir string
	// Passphrase is optional key material for software fallback backends.
	Passphrase []byte
	// RequireHardware forbids falling back to a software backend.
	RequireHardware bool
	// PreferHardware asks the sealer to use a hardware backend when available.
	PreferHardware bool
	// Backend optionally forces a named backend ("dpapi", "cng-tpm",
	// "keychain", "systemd-creds", "argon2id", ...). Empty means auto.
	Backend string
}

// AtomicWriteSealedFile seals plaintext and atomically writes the ciphertext
// to path with the given permissions. It never leaves a partially written
// destination file.
func AtomicWriteSealedFile(ctx context.Context, s Sealer, path, label string, plaintext []byte, perm fs.FileMode) error {
	if s == nil {
		return errors.New("sealer: nil sealer")
	}
	sealed, err := s.Seal(ctx, label, plaintext)
	if err != nil {
		return err
	}
	return atomicWriteFile(path, sealed, perm)
}

// AtomicWriteFile atomically replaces path with data.
func AtomicWriteFile(path string, data []byte, perm fs.FileMode) error {
	return atomicWriteFile(path, data, perm)
}

func atomicWriteFile(path string, data []byte, perm fs.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		_ = tmp.Close()
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpName, perm); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("sealer: atomic rename: %w", err)
	}
	cleanup = false
	return nil
}
