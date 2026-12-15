//go:build linux

package sealer

import (
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
)

type systemdCredsSealer struct{}

func (systemdCredsSealer) BackendName() string { return "systemd-creds" }

func credName(label string) string {
	return "salp-" + hex.EncodeToString([]byte(label))
}

func (systemdCredsSealer) Seal(ctx context.Context, label string, plaintext []byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(plaintext) == 0 {
		return nil, ErrEmptyPlaintext
	}
	cmd := exec.CommandContext(ctx, "systemd-creds", "encrypt", "--name="+credName(label), "-", "-")
	cmd.Stdin = bytes.NewReader(plaintext)
	var out, errBuf bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errBuf
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("sealer: systemd-creds encrypt: %w: %s", err, errBuf.String())
	}
	return out.Bytes(), nil
}

func (systemdCredsSealer) Unseal(ctx context.Context, label string, ciphertext []byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(ciphertext) == 0 {
		return nil, ErrEmptyCiphertext
	}
	cmd := exec.CommandContext(ctx, "systemd-creds", "decrypt", "--name="+credName(label), "-", "-")
	cmd.Stdin = bytes.NewReader(ciphertext)
	var out, errBuf bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errBuf
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("%w: systemd-creds decrypt: %v: %s", ErrLabelMismatch, err, errBuf.String())
	}
	return out.Bytes(), nil
}

// ProbeTPM2 reports whether a Linux TPM 2.0 resource manager or device node
// is present.
func ProbeTPM2() bool {
	for _, p := range []string{"/dev/tpmrm0", "/dev/tpm0"} {
		if _, err := os.Stat(p); err == nil {
			return true
		}
	}
	return false
}

// ProbeSystemdCreds reports whether systemd-creds is available on PATH.
func ProbeSystemdCreds() bool {
	_, err := exec.LookPath("systemd-creds")
	return err == nil
}

// NewPlatformSealer selects the best available Linux sealing backend.
// Preference order: systemd-creds (when hardware/TMP2 is requested and
// available), then the Argon2id key-file fallback.
func NewPlatformSealer(cfg SealerConfig) (Sealer, error) {
	backend := cfg.Backend
	switch backend {
	case "", "auto":
		if cfg.PreferHardware || cfg.RequireHardware {
			if ProbeTPM2() && ProbeSystemdCreds() {
				return systemdCredsSealer{}, nil
			}
			if cfg.RequireHardware {
				return nil, ErrHardwareKeyRequired
			}
		}
		backend = "argon2id"
	case "systemd-creds":
		if !ProbeSystemdCreds() {
			if cfg.RequireHardware {
				return nil, ErrHardwareKeyRequired
			}
			return nil, fmt.Errorf("sealer: systemd-creds unavailable")
		}
		return systemdCredsSealer{}, nil
	case "argon2id":
		if cfg.RequireHardware {
			return nil, ErrHardwareKeyRequired
		}
	default:
		return nil, fmt.Errorf("sealer: unsupported linux backend %q", backend)
	}
	return loadSoftwareKey(cfg, "argon2id")
}
