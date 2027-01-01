package drive

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestReplicateFile3MiBAndOfflineIndependentCopy is the end-to-end replica
// loop: A publishes 3 MiB, pushes every chunk to B over the drive wire, B
// acknowledges only after verifying and persisting, A records the confirmed
// peer, B discovers the file table and downloads after an A restart-style
// restart, A goes away, an independent node D pulls the file from B's replica
// only, and both A and B restart from disk with identical hashes.
func TestReplicateFile3MiBAndOfflineIndependentCopy(t *testing.T) {
	ctx := context.Background()
	dirA, dirB, dirD := t.TempDir(), t.TempDir(), t.TempDir()

	svcA := NewService(nil)
	if err := svcA.ConfigureStore(dirA); err != nil {
		t.Fatalf("A ConfigureStore: %v", err)
	}
	svcA.SetWireAuthorizer(groupAuthorizer(map[string]map[string]bool{"team": {"peer-b": true, "peer-d": true}}))

	svcB := NewService(nil)
	if err := svcB.ConfigureStore(dirB); err != nil {
		t.Fatalf("B ConfigureStore: %v", err)
	}
	svcB.SetWireAuthorizer(groupAuthorizer(map[string]map[string]bool{"team": {"peer-a": true, "peer-d": true}}))

	svcD := NewService(nil)
	if err := svcD.ConfigureStore(dirD); err != nil {
		t.Fatalf("D ConfigureStore: %v", err)
	}

	payload := make([]byte, 3<<20)
	if _, err := rand.Read(payload); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	wantSum := sha256.Sum256(payload)
	wantHash := hex.EncodeToString(wantSum[:])

	rec, err := svcA.StoreGroupFile("team", "artifact-3m.bin", payload, 1)
	if err != nil {
		t.Fatalf("StoreGroupFile: %v", err)
	}
	if rec.Size != 3<<20 || rec.SHA256 != wantHash || len(rec.ChunkHashes) != 3 {
		t.Fatalf("unexpected record: size=%d sha=%s chunks=%d", rec.Size, rec.SHA256, len(rec.ChunkHashes))
	}

	// A pushes the file to its same-group online peer B.
	svcA.SetPeerStream(func(ctx context.Context, groupID string) ([]net.Conn, func(), error) {
		if groupID != "team" {
			return nil, nil, errors.New("drive: not a member of group " + groupID)
		}
		cB, doneB := pipeAs(ctx, svcB, "peer-a", "peer-b")
		return []net.Conn{cB}, doneB, nil
	})
	added, err := svcA.ReplicateFile(ctx, rec.FileID, 1)
	if err != nil || len(added) != 1 || added[0] != "peer-b" {
		t.Fatalf("ReplicateFile = %v, %v", added, err)
	}
	if got := svcA.ListGroupFiles("team"); len(got) != 1 || len(got[0].ConfirmedPeers) != 1 || got[0].ConfirmedPeers[0] != "peer-b" {
		t.Fatalf("A did not record confirmed peer: %+v", got)
	}
	// B holds the chunks but has not synced the directory entry yet.
	if len(svcB.ListFiles()) != 0 {
		t.Fatalf("B must not learn directory metadata from put_chunk: %+v", svcB.ListFiles())
	}

	// B discovers the file table from A while A is online.
	connBA, doneBA := pipeAs(ctx, svcA, "peer-b", "peer-a")
	tableAdded, err := svcB.SyncFileTable(connBA, "team")
	doneBA()
	if err != nil || tableAdded != 1 {
		t.Fatalf("B SyncFileTable = %d, %v", tableAdded, err)
	}
	bRecs := svcB.ListGroupFiles("team")
	if len(bRecs) != 1 || bRecs[0].FileID != rec.FileID || bRecs[0].LocalSaved {
		t.Fatalf("B sync must produce a directory-only entry: %+v", bRecs)
	}

	// A goes offline: B can no longer dial anyone.
	svcA.SetPeerStream(nil)
	svcB.SetPeerStream(func(ctx context.Context, groupID string) ([]net.Conn, func(), error) {
		return nil, nil, errors.New("drive: no online group peer")
	})
	// B downloads from its own replica copy while A is unreachable.
	saved, data, err := svcB.FetchFile(ctx, rec.FileID)
	if err != nil {
		t.Fatalf("B FetchFile with A offline: %v", err)
	}
	gotSum := sha256.Sum256(data)
	if !bytes.Equal(data, payload) || hex.EncodeToString(gotSum[:]) != wantHash {
		t.Fatal("B replica download does not match original hash")
	}
	if !saved.LocalSaved {
		t.Fatalf("B record should be marked locally saved after a verified local read: %+v", saved)
	}
	if len(svcB.ListGroupFiles("team")) != 1 {
		t.Fatal("B download must not duplicate the directory entry")
	}

	// Independent node D never saw A. It discovers the entry from B...
	connDB, doneDB := pipeAs(ctx, svcB, "peer-d", "peer-b")
	addedD, err := svcD.SyncFileTable(connDB, "team")
	doneDB()
	if err != nil || addedD != 1 {
		t.Fatalf("D SyncFileTable from B = %d, %v", addedD, err)
	}
	dRecs := svcD.ListGroupFiles("team")
	if len(dRecs) != 1 || dRecs[0].LocalSaved {
		t.Fatalf("D must see a directory-only entry: %+v", dRecs)
	}
	// ...and stays directory-only across its own restart until it downloads.
	dRestarted := NewService(nil)
	if err := dRestarted.ConfigureStore(dirD); err != nil {
		t.Fatalf("D restart ConfigureStore: %v", err)
	}
	if got := dRestarted.ListGroupFiles("team"); len(got) != 1 || got[0].LocalSaved || got[0].FileID != rec.FileID {
		t.Fatalf("D directory-only entry changed after restart: %+v", got)
	}
	if _, _, err := dRestarted.FetchFile(ctx, rec.FileID); err == nil {
		t.Fatal("D must not serve a file it never downloaded")
	}
	// D pulls every chunk from B (A is offline the whole time).
	connDB2, doneDB2 := pipeAs(ctx, svcB, "peer-d", "peer-b")
	dSaved, dData, fetched, err := dRestarted.FetchFileFromPeer(connDB2, dRecs[0])
	doneDB2()
	if err != nil {
		t.Fatalf("D pull from B: %v", err)
	}
	if fetched != len(rec.ChunkHashes) || !dSaved.LocalSaved || !bytes.Equal(dData, payload) {
		t.Fatalf("D replica pull wrong: fetched=%d localSaved=%v len=%d", fetched, dSaved.LocalSaved, len(dData))
	}

	// Both ends restart from disk; the hashes still match the original.
	restartedA := NewService(nil)
	if err := restartedA.ConfigureStore(dirA); err != nil {
		t.Fatalf("A restart: %v", err)
	}
	aFiles := restartedA.ListGroupFiles("team")
	if len(aFiles) != 1 || !aFiles[0].LocalSaved || len(aFiles[0].ConfirmedPeers) != 1 || aFiles[0].ConfirmedPeers[0] != "peer-b" {
		t.Fatalf("A manifest after restart: %+v", aFiles)
	}
	_, aAfter, err := restartedA.ReadFile(rec.FileID)
	if err != nil || !bytes.Equal(aAfter, payload) {
		t.Fatalf("A read after restart: %v", err)
	}
	restartedB := NewService(nil)
	if err := restartedB.ConfigureStore(dirB); err != nil {
		t.Fatalf("B restart: %v", err)
	}
	_, bAfter, err := restartedB.ReadFile(rec.FileID)
	if err != nil || !bytes.Equal(bAfter, payload) {
		t.Fatalf("B read after restart: %v", err)
	}
	if sha256.Sum256(bAfter) != wantSum {
		t.Fatal("B post-restart hash differs")
	}
	dRestart2 := NewService(nil)
	if err := dRestart2.ConfigureStore(dirD); err != nil {
		t.Fatalf("D second restart: %v", err)
	}
	_, dAfter, err := dRestart2.ReadFile(rec.FileID)
	if err != nil || !bytes.Equal(dAfter, payload) {
		t.Fatalf("D read after restart: %v", err)
	}
}

func TestDriveWireDuplicateDeliveryIsIdempotent(t *testing.T) {
	ctx := context.Background()
	svc := NewService(nil)
	svc.SetWireAuthorizer(groupAuthorizer(map[string]map[string]bool{"team": {"peer-ok": true}}))
	conn, done := pipeAs(ctx, svc, "peer-ok", "peer-x")
	defer done()
	data := bytes.Repeat([]byte("dup-chunk-"), 1000)
	h := chunkHash(data)
	for i := 0; i < 3; i++ {
		resp, err := CallStreamGroup(conn, "put_chunk", "team", h, data)
		if err != nil || resp["ok"] != true || resp["hash"] != h {
			t.Fatalf("put_chunk #%d: err=%v resp=%+v", i, err, resp)
		}
	}
	svc.mu.RLock()
	n := len(svc.chunks)
	svc.mu.RUnlock()
	if n != 1 {
		t.Fatalf("duplicate delivery stored %d chunks, want 1", n)
	}
	resp, err := CallStreamGroup(conn, "get_chunk", "team", h, nil)
	if err != nil || resp["ok"] != true {
		t.Fatalf("get_chunk after duplicates: %v %+v", err, resp)
	}
	raw, _ := base64.StdEncoding.DecodeString(resp["data_b64"].(string))
	if !bytes.Equal(raw, data) {
		t.Fatal("chunk corrupted after duplicate delivery")
	}
}

// flakyConn fails the first `fails` writes to simulate a transient link error.
type flakyConn struct {
	net.Conn
	fails int
}

func (f *flakyConn) Write(p []byte) (int, error) {
	if f.fails > 0 {
		f.fails--
		return 0, errors.New("flaky: transient write failure")
	}
	return f.Conn.Write(p)
}

func TestPushChunkRetriesTransientFailure(t *testing.T) {
	ctx := context.Background()
	svc := NewService(nil)
	svc.SetWireAuthorizer(groupAuthorizer(map[string]map[string]bool{"team": {"peer-ok": true}}))
	conn, done := pipeAs(ctx, svc, "peer-ok", "peer-x")
	defer done()
	data := []byte("retry-chunk-payload")
	h := chunkHash(data)
	flaky := &flakyConn{Conn: conn, fails: 2}
	if err := pushChunkWithRetry(ctx, flaky, "team", h, data); err != nil {
		t.Fatalf("pushChunkWithRetry after 2 transient failures: %v", err)
	}
	if flaky.fails != 0 {
		t.Fatalf("expected retries to consume the failures, %d left", flaky.fails)
	}
	resp, err := CallStreamGroup(conn, "get_chunk", "team", h, nil)
	if err != nil || resp["ok"] != true {
		t.Fatalf("chunk missing after retry: %v %+v", err, resp)
	}
}

// fakeChunkServer speaks the drive wire framing directly, answering each
// request from responder.
func fakeChunkServer(ctx context.Context, conn net.Conn, responder func(req driveWireRequest) map[string]any) {
	defer conn.Close()
	for {
		if ctx.Err() != nil {
			return
		}
		var lb [4]byte
		if _, err := io.ReadFull(conn, lb[:]); err != nil {
			return
		}
		n := binary.BigEndian.Uint32(lb[:])
		raw := make([]byte, n)
		if _, err := io.ReadFull(conn, raw); err != nil {
			return
		}
		var req driveWireRequest
		if err := json.Unmarshal(raw, &req); err != nil {
			return
		}
		out, _ := json.Marshal(responder(req))
		var ol [4]byte
		binary.BigEndian.PutUint32(ol[:], uint32(len(out)))
		if _, err := conn.Write(ol[:]); err != nil {
			return
		}
		if _, err := conn.Write(out); err != nil {
			return
		}
	}
}

func TestFetchRejectsCorruptChunkFromWire(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	payload := bytes.Repeat([]byte("good-chunk-"), 500)
	h := chunkHash(payload)
	srv, cli := net.Pipe()
	go fakeChunkServer(ctx, srv, func(req driveWireRequest) map[string]any {
		if req.Op == "get_chunk" {
			bad := append([]byte(nil), payload...)
			bad[0] ^= 0xff
			return map[string]any{"ok": true, "hash": h, "data_b64": base64.StdEncoding.EncodeToString(bad)}
		}
		return map[string]any{"ok": false, "error": "unsupported"}
	})
	defer cli.Close()
	svc := NewService(nil)
	rec := FileRecord{FileID: h, SHA256: h, GroupID: "team", Name: "corrupt.bin", ChunkHashes: []string{h}, Size: int64(len(payload))}
	if _, _, _, err := svc.FetchFileFromPeer(cli, rec); err == nil {
		t.Fatal("corrupt chunk from wire must be rejected")
	}
	if len(svc.chunks) != 0 || len(svc.ListFiles()) != 0 {
		t.Fatalf("corrupt fetch must not persist anything: chunks=%d files=%d", len(svc.chunks), len(svc.ListFiles()))
	}
}

func TestLiveReplicaHealthAndConfirmHTTP(t *testing.T) {
	ctx := context.Background()
	svcA := NewService(nil)
	holder := NewService(nil)
	holder.SetWireAuthorizer(groupAuthorizer(map[string]map[string]bool{"team": {"peer-a": true}}))
	empty := NewService(nil)
	empty.SetWireAuthorizer(groupAuthorizer(map[string]map[string]bool{"team": {"peer-a": true}}))

	payload := []byte("health-probe-payload")
	rec, err := svcA.StoreGroupFile("team", "h.bin", payload, 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := holder.StoreGroupFile("team", "h.bin", payload, 1); err != nil {
		t.Fatal(err)
	}

	// Peer answers but holds nothing: confirm_replica over HTTP is refused.
	svcA.SetPeerStream(func(ctx context.Context, groupID string) ([]net.Conn, func(), error) {
		c, done := pipeAs(ctx, empty, "peer-a", "peer-holder")
		return []net.Conn{c}, done, nil
	})
	body, _ := json.Marshal(map[string]string{"file_id": rec.FileID, "peer_id": "peer-holder"})
	rr := httptest.NewRecorder()
	svcA.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/p/drive/api/confirm_replica", bytes.NewReader(body)))
	if rr.Code != http.StatusConflict {
		t.Fatalf("confirm_replica against empty holder: %d %s", rr.Code, rr.Body.String())
	}
	if got := svcA.ListGroupFiles("team"); len(got[0].ConfirmedPeers) != 0 {
		t.Fatalf("empty holder must not be recorded as replica: %+v", got[0].ConfirmedPeers)
	}
	// Health without any confirmation is under-replicated, and the live probe
	// reports that it actually checked.
	h := svcA.CheckReplicaHealthLive(ctx, 1)
	if len(h) != 1 || !h[0].LiveChecked || !h[0].UnderReplicated || len(h[0].VerifiedPeers) != 0 {
		t.Fatalf("unexpected health before confirmation: %+v", h)
	}

	// A real holder answers: HTTP confirm_replica verifies and records it.
	svcA.SetPeerStream(func(ctx context.Context, groupID string) ([]net.Conn, func(), error) {
		c, done := pipeAs(ctx, holder, "peer-a", "peer-holder")
		return []net.Conn{c}, done, nil
	})
	rr = httptest.NewRecorder()
	svcA.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/p/drive/api/confirm_replica", bytes.NewReader(body)))
	if rr.Code != http.StatusOK {
		t.Fatalf("confirm_replica against real holder: %d %s", rr.Code, rr.Body.String())
	}
	h = svcA.CheckReplicaHealthLive(ctx, 1)
	if len(h) != 1 || !h[0].LiveChecked || h[0].UnderReplicated || len(h[0].VerifiedPeers) != 1 || h[0].VerifiedPeers[0] != "peer-holder" || len(h[0].StalePeers) != 0 {
		t.Fatalf("unexpected live health with real holder: %+v", h)
	}
	// HTTP /api/health uses the live probe.
	rr = httptest.NewRecorder()
	svcA.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/p/drive/api/health?target=1", nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("health route: %d %s", rr.Code, rr.Body.String())
	}
	var healthResp struct {
		OK    bool            `json:"ok"`
		Files []ReplicaHealth `json:"files"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &healthResp); err != nil || !healthResp.OK || len(healthResp.Files) != 1 || !healthResp.Files[0].LiveChecked {
		t.Fatalf("health route response: %v %+v", err, healthResp)
	}

	// Holder becomes a peer that no longer has the chunks: the field-based
	// confirmation is untouched, but live health flags it as stale.
	svcA.SetPeerStream(func(ctx context.Context, groupID string) ([]net.Conn, func(), error) {
		c, done := pipeAs(ctx, empty, "peer-a", "peer-holder")
		return []net.Conn{c}, done, nil
	})
	h = svcA.CheckReplicaHealthLive(ctx, 1)
	if len(h) != 1 || !h[0].LiveChecked || !h[0].UnderReplicated || h[0].ConfirmedCount != 1 || len(h[0].VerifiedPeers) != 0 || len(h[0].StalePeers) != 1 || h[0].StalePeers[0] != "peer-holder" {
		t.Fatalf("unexpected live health with stale holder: %+v", h)
	}
}

func TestReplicateFailsWhenNoHolderAvailable(t *testing.T) {
	ctx := context.Background()
	svc := NewService(nil)
	rec, err := svc.StoreGroupFile("team", "lonely.bin", []byte("lonely-payload"), 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.ReplicateFile(ctx, rec.FileID, 1); err == nil || !strings.Contains(err.Error(), "no peer connection") {
		t.Fatalf("expected missing peer stream error, got %v", err)
	}
	svc.SetPeerStream(func(ctx context.Context, groupID string) ([]net.Conn, func(), error) {
		return nil, nil, errors.New("drive: no online group peer")
	})
	if _, err := svc.ReplicateFile(ctx, rec.FileID, 1); err == nil {
		t.Fatal("expected replication failure without peers")
	}
	if got := svc.ListGroupFiles("team"); len(got) != 1 || len(got[0].ConfirmedPeers) != 0 {
		t.Fatalf("failed replication must not claim confirmed peers: %+v", got)
	}
}
