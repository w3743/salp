package sealer

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestPlatformSealerRoundTrip(t *testing.T) {
	dir := t.TempDir()
	s, err := NewPlatformSealer(SealerConfig{Dir: dir, Passphrase: []byte("test-passphrase")})
	if err != nil {
		t.Fatalf("NewPlatformSealer: %v", err)
	}
	if s.BackendName() == "" {
		t.Fatal("empty backend name")
	}
	plain := []byte("salp secret payload")
	sealed, err := s.Seal(context.Background(), "identity/main", plain)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	if bytes.Contains(sealed, plain) {
		t.Fatal("ciphertext contains plaintext")
	}
	got, err := s.Unseal(context.Background(), "identity/main", sealed)
	if err != nil {
		t.Fatalf("Unseal: %v", err)
	}
	if !bytes.Equal(got, plain) {
		t.Fatalf("roundtrip mismatch: %q", got)
	}
}

func TestPlatformSealerRejectsWrongLabel(t *testing.T) {
	s, err := NewPlatformSealer(SealerConfig{Dir: t.TempDir(), Passphrase: []byte("test-passphrase")})
	if err != nil {
		t.Fatalf("NewPlatformSealer: %v", err)
	}
	sealed, err := s.Seal(context.Background(), "label-a", []byte("payload"))
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	if _, err := s.Unseal(context.Background(), "label-b", sealed); !errors.Is(err, ErrLabelMismatch) {
		t.Fatalf("expected ErrLabelMismatch, got %v", err)
	}
}

func TestPlatformSealerRejectsTamperAndEmpty(t *testing.T) {
	s, err := NewPlatformSealer(SealerConfig{Dir: t.TempDir(), Passphrase: []byte("test-passphrase")})
	if err != nil {
		t.Fatalf("NewPlatformSealer: %v", err)
	}
	if _, err := s.Seal(context.Background(), "x", nil); !errors.Is(err, ErrEmptyPlaintext) {
		t.Fatalf("expected ErrEmptyPlaintext, got %v", err)
	}
	if _, err := s.Unseal(context.Background(), "x", nil); !errors.Is(err, ErrEmptyCiphertext) {
		t.Fatalf("expected ErrEmptyCiphertext, got %v", err)
	}
	sealed, err := s.Seal(context.Background(), "x", []byte("payload"))
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	tampered := append([]byte(nil), sealed...)
	tampered[len(tampered)-1] ^= 0xff
	if _, err := s.Unseal(context.Background(), "x", tampered); err == nil {
		t.Fatal("expected tampered ciphertext to be rejected")
	}
}

func TestAtomicWriteSealedFile(t *testing.T) {
	dir := t.TempDir()
	s, err := NewPlatformSealer(SealerConfig{Dir: dir, Passphrase: []byte("test-passphrase")})
	if err != nil {
		t.Fatalf("NewPlatformSealer: %v", err)
	}
	path := filepath.Join(dir, "state", "identity.sealed")
	plain := []byte("state-data")
	if err := AtomicWriteSealedFile(context.Background(), s, path, "identity", plain, 0o600); err != nil {
		t.Fatalf("AtomicWriteSealedFile: %v", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	got, err := s.Unseal(context.Background(), "identity", raw)
	if err != nil {
		t.Fatalf("Unseal: %v", err)
	}
	if !bytes.Equal(got, plain) {
		t.Fatalf("got %q", got)
	}
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Fatalf("expected only final file, got %d entries", len(entries))
	}
}
