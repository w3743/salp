//go:build darwin

package sealer

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os/exec"
	"strings"
)

const keychainService = "salp-sealer"

type keychainSealer struct{}

func (keychainSealer) BackendName() string { return "keychain" }

func keychainAccount(label string) string {
	sum := sha256.Sum256([]byte("salp-sealer-account:" + label))
	return "salp-" + hex.EncodeToString(sum[:16])
}

func (keychainSealer) Seal(ctx context.Context, label string, plaintext []byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(plaintext) == 0 {
		return nil, ErrEmptyPlaintext
	}
	value := base64.StdEncoding.EncodeToString(plaintext)
	cmd := exec.CommandContext(ctx, "security", "add-generic-password",
		"-U", "-s", keychainService, "-a", keychainAccount(label), "-w", value)
	var errBuf bytes.Buffer
	cmd.Stderr = &errBuf
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("sealer: keychain store: %w: %s", err, errBuf.String())
	}
	// Return a marker with the label hash so Unseal never confuses an
	// in-memory keychain reference with raw ciphertext.
	sum := sha256.Sum256([]byte(value))
	return []byte("SKC1:" + hex.EncodeToString(sum[:])), nil
}

func (keychainSealer) Unseal(ctx context.Context, label string, ciphertext []byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(ciphertext) == 0 {
		return nil, ErrEmptyCiphertext
	}
	if !strings.HasPrefix(string(ciphertext), "SKC1:") {
		return nil, ErrLabelMismatch
	}
	cmd := exec.CommandContext(ctx, "security", "find-generic-password",
		"-s", keychainService, "-a", keychainAccount(label), "-w")
	var out, errBuf bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errBuf
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("%w: keychain lookup: %v: %s", ErrLabelMismatch, err, errBuf.String())
	}
	value := strings.TrimSpace(out.String())
	plain, err := base64.StdEncoding.DecodeString(value)
	if err != nil {
		return nil, ErrLabelMismatch
	}
	sum := sha256.Sum256([]byte(value))
	if string(ciphertext) != "SKC1:"+hex.EncodeToString(sum[:]) {
		return nil, ErrLabelMismatch
	}
	return plain, nil
}

// NewPlatformSealer selects the macOS Keychain backend with an Argon2id
// fallback when the `security` tool is unavailable.
func NewPlatformSealer(cfg SealerConfig) (Sealer, error) {
	backend := cfg.Backend
	switch backend {
	case "", "auto", "keychain":
		if _, err := exec.LookPath("security"); err == nil {
			return keychainSealer{}, nil
		}
		if cfg.RequireHardware {
			return nil, ErrHardwareKeyRequired
		}
		return loadSoftwareKey(cfg, "argon2id")
	case "argon2id":
		if cfg.RequireHardware {
			return nil, ErrHardwareKeyRequired
		}
		return loadSoftwareKey(cfg, "argon2id")
	default:
		return nil, fmt.Errorf("sealer: unsupported darwin backend %q", backend)
	}
}
