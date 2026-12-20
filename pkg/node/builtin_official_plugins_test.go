//go:build builtin_official_plugins

package node

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/w3743/salp/plugins/im"
)

func TestBuiltinBundleVoiceKeyAndPersistentStores(t *testing.T) {
	dir := t.TempDir()
	b := buildBuiltinBundle(nil, nil, nil)
	if b.IM == nil || b.Drive == nil || b.Voice == nil || b.Ledger == nil {
		t.Fatal("expected all builtin services to be initialized")
	}
	for _, name := range []string{"im", "drive", "voice", "ledger"} {
		if b.API[name] == nil {
			t.Fatalf("missing API handler for %q", name)
		}
	}

	// Verify IM epoch key lookup returns a defensive copy for public group epoch 1.
	key, ok := b.IM.GroupEpochKey(im.PublicGroupID, 1)
	if !ok || !bytes.Equal(key, im.PublicGroupEpochKey()) {
		t.Fatalf("unexpected public group key: ok=%v len=%d", ok, len(key))
	}
	key[0] ^= 0xff
	key2, ok := b.IM.GroupEpochKey(im.PublicGroupID, 1)
	if !ok || !bytes.Equal(key2, im.PublicGroupEpochKey()) {
		t.Fatal("GroupEpochKey did not return a defensive copy")
	}
	if _, ok := b.IM.GroupEpochKey(im.PublicGroupID, 2); ok {
		t.Fatal("expected wrong epoch to be rejected")
	}
	if _, ok := b.IM.GroupEpochKey("unknown", 1); ok {
		t.Fatal("expected unknown group to be rejected")
	}

	// Verify configureStores creates persistent IM & Drive directories.
	if err := b.configureStores(dir); err != nil {
		t.Fatalf("configureStores: %v", err)
	}
	if b.IM.Store() == nil {
		t.Fatal("expected IM durable store to be configured")
	}
	for _, sub := range []string{filepath.Join(dir, "plugins", "im"), filepath.Join(dir, "plugins", "drive")} {
		if info, err := os.Stat(sub); err != nil || !info.IsDir() {
			t.Fatalf("expected store directory %s to exist: err=%v", sub, err)
		}
	}
	// Persist a message and a file, then confirm reload through a fresh bundle.
	msg, err := b.IM.Store().RecordOutgoing("g1", "peer-A", "persisted-via-bundle")
	if err != nil {
		t.Fatalf("IM RecordOutgoing: %v", err)
	}
	rec, err := b.Drive.StoreGroupFile("g1", "bundle.txt", []byte("bundle-drive-data"), 1)
	if err != nil {
		t.Fatalf("Drive StoreGroupFile: %v", err)
	}
	b2 := buildBuiltinBundle(nil, nil, nil)
	if err := b2.configureStores(dir); err != nil {
		t.Fatalf("b2 configureStores: %v", err)
	}
	if msgs := b2.IM.Store().Messages("g1"); len(msgs) != 1 || msgs[0].MessageID != msg.MessageID {
		t.Fatalf("expected IM message to persist across restart, got %+v", msgs)
	}
	if _, data, err := b2.Drive.ReadFile(rec.FileID); err != nil || string(data) != "bundle-drive-data" {
		t.Fatalf("expected Drive file to persist across restart: err=%v data=%q", err, data)
	}
}
