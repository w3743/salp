package drive

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
)

// TestDeleteRollsBackWhenManifestPersistFails blocks the manifest path with a
// directory so the atomic rename fails. The failed delete must leave the live
// record, its group grants, its in-memory cache and every chunk file intact,
// both in the running service and after a restart. Once persistence works
// again the same delete must tombstone the entry and reclaim its chunks.
func TestDeleteRollsBackWhenManifestPersistFails(t *testing.T) {
	dir := t.TempDir()
	svc := NewService(nil)
	if err := svc.ConfigureStore(dir); err != nil {
		t.Fatalf("ConfigureStore: %v", err)
	}
	payload := twoGroupPayload()
	rec, err := svc.StoreGroupFile("g1", "keep.bin", payload, 0)
	if err != nil {
		t.Fatalf("store g1: %v", err)
	}
	if len(rec.ChunkHashes) < 2 {
		t.Fatalf("test payload should span multiple chunks, got %d", len(rec.ChunkHashes))
	}
	manifestPath := filepath.Join(dir, driveManifestFile)
	original, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatalf("read manifest: %v", err)
	}

	chunkPath := func(h string) string { return filepath.Join(dir, driveChunksDir, h) }
	assertChunksIntact := func(s *Service) {
		t.Helper()
		s.mu.RLock()
		defer s.mu.RUnlock()
		for _, h := range rec.ChunkHashes {
			if !s.groupOwnsChunkLocked("g1", h) {
				t.Fatalf("chunk %s lost its g1 grant", h)
			}
			if _, ok := s.chunks[h]; !ok {
				t.Fatalf("chunk %s missing from in-memory cache", h)
			}
			data, ok, err := s.loadChunkLocked(h)
			if err != nil || !ok || sha256Hex(data) != h {
				t.Fatalf("chunk %s unreadable after rollback: ok=%v err=%v", h, ok, err)
			}
		}
	}
	assertChunksOnDisk := func() {
		t.Helper()
		for _, h := range rec.ChunkHashes {
			if _, err := os.Stat(chunkPath(h)); err != nil {
				t.Fatalf("chunk file %s removed: %v", h, err)
			}
		}
	}
	assertChunksIntact(svc)
	assertChunksOnDisk()

	// Make the next manifest write fail: atomicWriteFile creates its temp file
	// and then renames it over manifest.json, which fails atomically while the
	// path is occupied by a directory. The old manifest is parked aside.
	backup := manifestPath + ".saved"
	if err := os.Rename(manifestPath, backup); err != nil {
		t.Fatalf("park manifest: %v", err)
	}
	if err := os.Mkdir(manifestPath, 0o700); err != nil {
		t.Fatalf("block manifest path: %v", err)
	}
	restoreManifest := func() {
		t.Helper()
		if err := os.Remove(manifestPath); err != nil && !os.IsNotExist(err) {
			t.Fatalf("unblock manifest path: %v", err)
		}
		if err := os.Rename(backup, manifestPath); err != nil {
			t.Fatalf("restore manifest: %v", err)
		}
	}

	if svc.DeleteFileInGroup("g1", rec.FileID) {
		restoreManifest()
		t.Fatal("DeleteFileInGroup succeeded although the manifest write failed")
	}
	assertChunksIntact(svc)
	assertChunksOnDisk()
	got, ok := svc.getRecordInGroup("g1", rec.FileID)
	if !ok || got.Deleted || !got.LocalSaved || got.Name != "keep.bin" {
		restoreManifest()
		t.Fatalf("record not rolled back: ok=%v rec=%+v", ok, got)
	}
	if listed := svc.ListGroupFiles("g1"); len(listed) != 1 || listed[0].Name != "keep.bin" {
		restoreManifest()
		t.Fatalf("g1 directory changed by failed delete: %+v", listed)
	}
	if _, data, err := svc.ReadFileInGroup("g1", rec.FileID); err != nil || !bytes.Equal(data, payload) {
		restoreManifest()
		t.Fatalf("in-memory download after failed delete: err=%v len=%d", err, len(data))
	}

	restoreManifest()
	after, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatalf("read restored manifest: %v", err)
	}
	if !bytes.Equal(original, after) {
		t.Fatal("failed delete rewrote the manifest")
	}

	restarted := NewService(nil)
	if err := restarted.ConfigureStore(dir); err != nil {
		t.Fatalf("restart ConfigureStore: %v", err)
	}
	list := restarted.ListGroupFiles("g1")
	if len(list) != 1 || list[0].Name != "keep.bin" || !list[0].LocalSaved {
		t.Fatalf("g1 entry after restart: %+v", list)
	}
	rec2, data, err := restarted.ReadFileInGroup("g1", rec.FileID)
	if err != nil || !bytes.Equal(data, payload) {
		t.Fatalf("restart download after failed delete: err=%v len=%d", err, len(data))
	}
	sum := sha256.Sum256(data)
	if gotSum := hex.EncodeToString(sum[:]); gotSum != rec2.FileID {
		t.Fatalf("restart download sha256 = %s, want %s", gotSum, rec2.FileID)
	}
	for _, h := range rec.ChunkHashes {
		if _, err := os.Stat(chunkPath(h)); err != nil {
			t.Fatalf("chunk file %s lost across restart: %v", h, err)
		}
	}

	// With persistence healthy again the delete must succeed and reclaim the
	// now-unreferenced payloads.
	if !restarted.DeleteFileInGroup("g1", rec.FileID) {
		t.Fatal("retry DeleteFileInGroup returned false")
	}
	if listed := restarted.ListGroupFiles("g1"); len(listed) != 0 {
		t.Fatalf("g1 still listed after successful delete: %+v", listed)
	}
	for _, h := range rec.ChunkHashes {
		if _, err := os.Stat(chunkPath(h)); !os.IsNotExist(err) {
			t.Fatalf("orphan chunk file %s survived successful delete: %v", h, err)
		}
	}
	again := NewService(nil)
	if err := again.ConfigureStore(dir); err != nil {
		t.Fatalf("restart after delete: %v", err)
	}
	if listed := again.ListGroupFiles("g1"); len(listed) != 0 {
		t.Fatalf("deleted g1 entry resurrected after restart: %+v", listed)
	}
	tomb, ok := again.getRecordInGroup("g1", rec.FileID)
	if !ok || !tomb.Deleted || tomb.LocalSaved {
		t.Fatalf("g1 tombstone after restart: ok=%v rec=%+v", ok, tomb)
	}
}
