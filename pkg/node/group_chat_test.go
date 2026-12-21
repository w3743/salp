//go:build builtin_official_plugins

package node

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

type imBootstrapResp struct {
	Self   string `json:"self"`
	Groups []struct {
		GroupID  string `json:"group_id"`
		Messages []struct {
			Sender string `json:"sender"`
			Text   string `json:"text"`
			SentAt int64  `json:"sent_at"`
		} `json:"messages"`
	} `json:"groups"`
}

func fetchCSRF(t *testing.T, srv *httptest.Server) string {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, srv.URL+"/api/settings", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Salp-Terminal", "1")
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/settings status=%d", resp.StatusCode)
	}
	var doc struct {
		CSRF string `json:"csrf"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
		t.Fatal(err)
	}
	return doc.CSRF
}

func getIMBootstrap(t *testing.T, srv *httptest.Server, csrf string) imBootstrapResp {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, srv.URL+"/api/desktop/im/bootstrap", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Salp-CSRF", csrf)
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/desktop/im/bootstrap status=%d", resp.StatusCode)
	}
	var out imBootstrapResp
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	return out
}

func postGroupSend(t *testing.T, srv *httptest.Server, csrf, groupID, text string) {
	t.Helper()
	body, _ := json.Marshal(map[string]string{"group_id": groupID, "text": text})
	req, err := http.NewRequest(http.MethodPost, srv.URL+"/api/desktop/im/groups/send", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Salp-CSRF", csrf)
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/desktop/im/groups/send status=%d", resp.StatusCode)
	}
}

func countPublicMsg(boot imBootstrapResp, text string) int {
	n := 0
	for _, g := range boot.Groups {
		if g.GroupID != "public" {
			continue
		}
		for _, m := range g.Messages {
			if m.Text == text {
				n++
			}
		}
	}
	return n
}

func TestTwoNodePublicGroupChatEndToEndAndRestart(t *testing.T) {
	ctx := context.Background()
	dirA := t.TempDir()
	dirB := t.TempDir()

	nodeA, err := New(Config{Mode: "desktop", Role: "leaf", DataDir: dirA})
	if err != nil {
		t.Fatal(err)
	}
	nodeB, err := New(Config{Mode: "desktop", Role: "leaf", DataDir: dirB})
	if err != nil {
		t.Fatal(err)
	}

	// Capture outgoing ciphertext from A so we can also replay it to verify dedup.
	var capMu sync.Mutex
	var captured []byte
	nodeA.privateMu.Lock()
	nodeA.initPublicRosterLocked()
	nodeA.publicRoster.merge(time.Now(), publicPeerEntry{
		PeerID:     nodeB.ident.PeerID,
		FabricIPv4: "100.64.9.2",
		SeenAt:     time.Now().Unix(),
	})
	nodeA.privateMu.Unlock()

	nodeB.privateMu.Lock()
	nodeB.initPublicRosterLocked()
	rosterB := nodeB.publicRoster
	nodeB.privateMu.Unlock()

	lnB, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer lnB.Close()
	go func() {
		for {
			conn, err := lnB.Accept()
			if err != nil {
				return
			}
			go rosterB.handleConn(conn)
		}
	}()

	var dialer net.Dialer
	nodeA.privateMu.Lock()
	nodeA.publicDialFn = func(ctx context.Context, _ string) (net.Conn, error) {
		c, err := dialer.DialContext(ctx, "tcp", lnB.Addr().String())
		if err != nil {
			return nil, err
		}
		return &captureConn{Conn: c, onWrite: func(p []byte) {
			capMu.Lock()
			captured = append(captured, p...)
			capMu.Unlock()
		}}, nil
	}
	nodeA.privateMu.Unlock()

	srvA := httptest.NewServer(nodeA.Handler())
	defer srvA.Close()
	srvB := httptest.NewServer(nodeB.Handler())
	defer srvB.Close()

	csrfA := fetchCSRF(t, srvA)
	csrfB := fetchCSRF(t, srvB)

	const msgText = "hello across devices"
	postGroupSend(t, srvA, csrfA, "public", msgText)

	// Poll Node B until the broadcast message arrives via handleConn -> OpenGroupMessage.
	deadline := time.Now().Add(4 * time.Second)
	for {
		bootB := getIMBootstrap(t, srvB, csrfB)
		if countPublicMsg(bootB, msgText) == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for public message on node B: %+v", bootB)
		}
		time.Sleep(50 * time.Millisecond)
	}

	// Replay the exact same wire frame to Node B and confirm deduplication.
	capMu.Lock()
	replay := append([]byte(nil), captured...)
	capMu.Unlock()
	if len(replay) > 0 {
		c, err := dialer.DialContext(ctx, "tcp", lnB.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		_, _ = c.Write(replay)
		_ = c.Close()
		time.Sleep(150 * time.Millisecond)
	}
	bootB := getIMBootstrap(t, srvB, csrfB)
	if n := countPublicMsg(bootB, msgText); n != 1 {
		t.Fatalf("expected deduplicated count=1 on node B, got %d", n)
	}

	// Close both nodes and reopen with the same DataDirs to verify restart persistence.
	srvA.Close()
	srvB.Close()
	_ = nodeA.Close(ctx)
	_ = nodeB.Close(ctx)

	nodeA2, err := New(Config{Mode: "desktop", Role: "leaf", DataDir: dirA})
	if err != nil {
		t.Fatal(err)
	}
	defer nodeA2.Close(ctx)
	nodeB2, err := New(Config{Mode: "desktop", Role: "leaf", DataDir: dirB})
	if err != nil {
		t.Fatal(err)
	}
	defer nodeB2.Close(ctx)

	srvA2 := httptest.NewServer(nodeA2.Handler())
	defer srvA2.Close()
	srvB2 := httptest.NewServer(nodeB2.Handler())
	defer srvB2.Close()

	if n := countPublicMsg(getIMBootstrap(t, srvA2, fetchCSRF(t, srvA2)), msgText); n != 1 {
		t.Fatalf("expected node A2 to rehydrate 1 message after restart, got %d", n)
	}
	if n := countPublicMsg(getIMBootstrap(t, srvB2, fetchCSRF(t, srvB2)), msgText); n != 1 {
		t.Fatalf("expected node B2 to rehydrate 1 message after restart, got %d", n)
	}
}

type captureConn struct {
	net.Conn
	onWrite func([]byte)
}

func (c *captureConn) Write(p []byte) (int, error) {
	if c.onWrite != nil {
		c.onWrite(append([]byte(nil), p...))
	}
	return c.Conn.Write(p)
}
