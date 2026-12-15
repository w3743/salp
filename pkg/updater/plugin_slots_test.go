package updater

import (
	"bytes"
	"os"
	"testing"
)

func TestPluginSlotStoreABActivateRollbackAndPersist(t *testing.T) {
	dir := t.TempDir()
	slots, err := OpenPluginSlotStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	v1 := []byte("version-one")
	slot, err := slots.Stage("im", "1.0.0", v1)
	if err != nil || slot != "a" {
		t.Fatalf("stage v1: slot=%q err=%v", slot, err)
	}
	if err := slots.Activate("im"); err != nil {
		t.Fatalf("activate v1: %v", err)
	}
	active, name, data, err := slots.Active("im")
	if err != nil || name != "a" || active.Version != "1.0.0" || !bytes.Equal(data, v1) {
		t.Fatalf("active v1: slot=%s active=%+v err=%v", name, active, err)
	}
	v2 := []byte("version-two")
	slot, err = slots.Stage("im", "1.1.0", v2)
	if err != nil || slot != "b" {
		t.Fatalf("stage v2: slot=%q err=%v", slot, err)
	}
	if err := slots.Activate("im"); err != nil {
		t.Fatalf("activate v2: %v", err)
	}
	active, name, data, err = slots.Active("im")
	if err != nil || name != "b" || active.Version != "1.1.0" || !bytes.Equal(data, v2) {
		t.Fatalf("active v2: slot=%s active=%+v err=%v", name, active, err)
	}
	if err := slots.Rollback("im"); err != nil {
		t.Fatalf("rollback: %v", err)
	}
	active, name, data, err = slots.Active("im")
	if err != nil || name != "a" || active.Version != "1.0.0" || !bytes.Equal(data, v1) {
		t.Fatalf("after rollback: slot=%s active=%+v err=%v", name, active, err)
	}
	// Reopen from disk and verify state and active artifact.
	reopened, err := OpenPluginSlotStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	active, name, data, err = reopened.Active("im")
	if err != nil || name != "a" || active.Version != "1.0.0" || !bytes.Equal(data, v1) {
		t.Fatalf("reopened active: slot=%s active=%+v err=%v", name, active, err)
	}
}

func TestPluginSlotStoreRejectsTamperedArtifact(t *testing.T) {
	dir := t.TempDir()
	slots, err := OpenPluginSlotStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := slots.Stage("im", "1.0.0", []byte("good")); err != nil {
		t.Fatal(err)
	}
	if err := slots.Activate("im"); err != nil {
		t.Fatal(err)
	}
	// Tamper with the active artifact on disk.
	path := dir + "/artifacts/im/a.bin"
	if err := os.WriteFile(path, []byte("evil"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := slots.Active("im"); err == nil {
		t.Fatal("tampered active slot must be rejected")
	}
}
