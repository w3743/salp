package appmgr

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"testing"
	"time"

	"github.com/w3743/salp/pkg/identity"
)

func TestSignedRegistryThresholdAndPackageBinding(t *testing.T) {
	now := time.Now()
	roots := identity.NewTrustStore()
	var keys []ed25519.PrivateKey
	for i := 0; i < 3; i++ {
		pub, key, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := roots.AddRoot(pub); err != nil {
			t.Fatal(err)
		}
		keys = append(keys, key)
	}
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	pkg, err := Sign("demo", "0.1.0", "Demo", []byte("<p>demo</p>"), key)
	if err != nil {
		t.Fatal(err)
	}
	hash := sha256.Sum256(pkg)
	entry := RegistryEntry{"demo", "Demo", "0.1.0", "web", "https://example.org/demo.json", hex.EncodeToString(hash[:]), hex.EncodeToString(pub)}
	signed := SignedRegistry{Registry: Registry{1, now.Add(time.Hour).Unix(), []RegistryEntry{entry}}}
	resign := func() {
		t.Helper()
		body, err := signed.Registry.SigningBytes()
		if err != nil {
			t.Fatal(err)
		}
		signed.Signatures = [][]byte{ed25519.Sign(keys[0], body), ed25519.Sign(keys[1], body)}
	}
	resign()
	if err := VerifyRegistry(signed, roots, now); err != nil {
		t.Fatal(err)
	}
	if err := VerifyRegistry(signed, roots, now.Add(2*time.Hour)); err == nil {
		t.Fatal("expired registry accepted")
	}
	signed.Signatures[1] = signed.Signatures[0]
	if err := VerifyRegistry(signed, roots, now); err == nil {
		t.Fatal("duplicate root counted twice")
	}
	resign()
	signed.Registry.Entries[0].URL = "https://example.org/replaced.json"
	if err := VerifyRegistry(signed, roots, now); err == nil {
		t.Fatal("registry URL was not signature-bound")
	}
	signed.Registry.Entries[0].URL = "http://example.org/demo.json"
	resign()
	if err := VerifyRegistry(signed, roots, now); err == nil {
		t.Fatal("insecure URL accepted")
	}
	store := NewStore(t.TempDir())
	changed := append([]byte(nil), pkg...)
	changed[0] ^= 1
	if _, err := store.installRegistryEntry(entry, changed); err == nil {
		t.Fatal("tampered package accepted")
	}
	wrongID := entry
	wrongID.ID = "replace"
	if _, err := store.installRegistryEntry(wrongID, pkg); err == nil {
		t.Fatal("different app ID accepted")
	}
	wrongPublisher := entry
	wrongPublisher.Publisher = hex.EncodeToString(roots.Roots()[0])
	if _, err := store.installRegistryEntry(wrongPublisher, pkg); err == nil {
		t.Fatal("different publisher accepted")
	}
	if got, err := store.installRegistryEntry(entry, pkg); err != nil || got.ID != entry.ID {
		t.Fatalf("install: %+v: %v", got, err)
	}
	if _, err := store.installRegistryEntry(entry, pkg); !errors.Is(err, ErrExists) {
		t.Fatalf("second install replaced first: %v", err)
	}
}
