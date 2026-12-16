package node

import (
	"os"
	"path/filepath"
	"testing"
)

func TestExplicitPassphraseDoesNotWriteUnprotectedKey(t *testing.T) {
	base := t.TempDir()
	path := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(path, []byte("strong-random-demo-passphrase\n"), 0600); err != nil {
		t.Fatal(err)
	}
	s, err := nodeSealer(Config{DataDir: base, SealerPassphraseFile: path})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := s.Seal(t.Context(), "test", []byte("record"))
	if err != nil {
		t.Fatal(err)
	}
	b, err := s.Unseal(t.Context(), "test", raw)
	if err != nil || string(b) != "record" {
		t.Fatal(err)
	}
	if _, err = os.Stat(filepath.Join(base, "sealer", ".sealer-key")); !os.IsNotExist(err) {
		t.Fatal("passphrase-enabled node persisted a raw key", err)
	}
	if err = os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err = nodeSealer(Config{DataDir: base, SealerPassphraseFile: path}); err == nil {
		t.Fatal("accepted a public passphrase file")
	}
}
