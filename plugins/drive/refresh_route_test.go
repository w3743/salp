package drive

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDriveRefreshRouteMergesOnceAndPullsOnDemand(t *testing.T) {
	svcA := NewService(nil)
	svcB := NewService(nil)
	payload := bytes.Repeat([]byte("drive-refresh-payload-"), 40)
	recA, err := svcA.StoreGroupFile("g1", "b.txt", payload, 0)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	svcA.SetWireAuthorizer(groupAuthorizer(map[string]map[string]bool{"g1": {"peer-b": true}}))
	dial := func(groupID string) ([]net.Conn, func(), error) {
		cB, done := pipeAs(ctx, svcA, "peer-b", "peer-a")
		return []net.Conn{cB}, done, nil
	}
	svcB.SetPeerStream(func(ctx context.Context, groupID string) ([]net.Conn, func(), error) {
		return dial(groupID)
	})
	post := func(body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "/p/drive/api/refresh", strings.NewReader(body))
		w := httptest.NewRecorder()
		svcB.ServeHTTP(w, r)
		return w
	}
	w := post(`{"group_id":"g1"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("refresh: %d %s", w.Code, w.Body.String())
	}
	var out struct {
		OK    bool `json:"ok"`
		Added int  `json:"added"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if !out.OK || out.Added != 1 {
		t.Fatalf("refresh = %+v", out)
	}
	// Re-refresh does not duplicate the entry.
	w = post(`{"group_id":"g1"}`)
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.Added != 0 {
		t.Fatalf("re-refresh added = %d, want 0", out.Added)
	}
	// Click-to-download pulls content from the peer and verifies it.
	r := httptest.NewRequest(http.MethodGet, "/p/drive/api/download?file_id="+recA.FileID+"&group_id=g1", nil)
	w = httptest.NewRecorder()
	svcB.ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("download: %d %s", w.Code, w.Body.String())
	}
	var dl struct {
		OK         bool   `json:"ok"`
		DataBase64 string `json:"data_base64"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &dl); err != nil {
		t.Fatal(err)
	}
	if !dl.OK || !bytes.Equal(decodeB64(t, dl.DataBase64), payload) {
		t.Fatalf("downloaded content mismatch")
	}
	// Without a dialer the refresh entry reports the missing configuration.
	svcB.SetPeerStream(nil)
	if w := post(`{"group_id":"g1"}`); w.Code != http.StatusNotImplemented {
		t.Fatalf("refresh without peer stream: %d", w.Code)
	}
}

func decodeB64(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestDriveRefreshSkipsWrongGroupPeer(t *testing.T) {
	svcA := NewService(nil)
	svcWrong := NewService(nil) // holds no g1 records
	svcB := NewService(nil)
	payload := []byte("drive-wrong-peer-payload")
	if _, err := svcA.StoreGroupFile("g1", "w.txt", payload, 0); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	svcWrong.SetWireAuthorizer(groupAuthorizer(map[string]map[string]bool{"g1": {"peer-b": true}}))
	svcA.SetWireAuthorizer(groupAuthorizer(map[string]map[string]bool{"g1": {"peer-b": true}}))
	cBw, doneW := pipeAs(ctx, svcWrong, "peer-b", "peer-wrong")
	cB, doneA := pipeAs(ctx, svcA, "peer-b", "peer-a")
	svcB.SetPeerStream(func(ctx context.Context, groupID string) ([]net.Conn, func(), error) {
		return []net.Conn{cBw, cB}, func() { doneW(); doneA() }, nil
	})
	r := httptest.NewRequest(http.MethodPost, "/p/drive/api/refresh", strings.NewReader(`{"group_id":"g1"}`))
	w := httptest.NewRecorder()
	svcB.ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("refresh: %d %s", w.Code, w.Body.String())
	}
	var out struct {
		OK    bool `json:"ok"`
		Added int  `json:"added"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if !out.OK || out.Added != 1 {
		t.Fatalf("wrong-peer-first refresh = %+v (silent zero would mask a missing group table)", out)
	}
}
