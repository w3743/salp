//go:build builtin_official_plugins

package node

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"image"
	"image/color"
	"image/png"
	"io"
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
			Sender         string `json:"sender"`
			SenderPub      string `json:"sender_pub,omitempty"`
			SenderVerified bool   `json:"sender_verified,omitempty"`
			Text           string `json:"text"`
			Image          *struct {
				ID       string `json:"id"`
				FileName string `json:"file_name"`
				Width    int    `json:"width"`
				Height   int    `json:"height"`
			} `json:"image,omitempty"`
			SentAt int64 `json:"sent_at"`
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
	pubB, err := nodeB.ident.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	senderKeyB := base64.RawURLEncoding.EncodeToString(pubB)
	nodeA.privateMu.Lock()
	nodeA.initPublicRosterLocked()
	nodeA.publicRoster.merge(time.Now(), publicPeerEntry{
		PeerID:     nodeB.ident.PeerID,
		FabricIPv4: "100.64.9.2",
		SeenAt:     time.Now().Unix(),
		Trusted:    true,
		SenderKey:  senderKeyB,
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
	var verifiedOnB bool
	for _, g := range bootB.Groups {
		if g.GroupID != "public" {
			continue
		}
		for _, m := range g.Messages {
			if m.Text == msgText {
				if m.Sender != nodeA.ident.PeerID || !m.SenderVerified || m.SenderPub == "" {
					t.Fatalf("expected verified sender %s on node B, got %+v", nodeA.ident.PeerID, m)
				}
				verifiedOnB = true
			}
		}
	}
	if !verifiedOnB {
		t.Fatal("missing verified message on node B")
	}

	// Spoofing From on the captured v2 wire frame must be rejected by node B.
	if len(replay) > 0 {
		var spoofed map[string]any
		if err := json.Unmarshal(bytes.TrimSpace(replay), &spoofed); err != nil {
			t.Fatalf("unmarshal captured frame: %v", err)
		}
		if spoofed["kind"] != publicGroupChatKindV2 {
			t.Fatalf("expected wire kind %q, got %v", publicGroupChatKindV2, spoofed["kind"])
		}
		spoofed["from"] = "owner-spoofed"
		spoofRaw, _ := json.Marshal(spoofed)
		c, err := dialer.DialContext(ctx, "tcp", lnB.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		_, _ = c.Write(append(spoofRaw, '\n'))
		respBuf := make([]byte, 1024)
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		nr, _ := c.Read(respBuf)
		_ = c.Close()
		if !bytes.Contains(respBuf[:nr], []byte(`"ok":false`)) {
			t.Fatalf("expected spoofed v2 frame to be rejected, got %q", string(respBuf[:nr]))
		}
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

	bootA2 := getIMBootstrap(t, srvA2, fetchCSRF(t, srvA2))
	if n := countPublicMsg(bootA2, msgText); n != 1 {
		t.Fatalf("expected node A2 to rehydrate 1 message after restart, got %d", n)
	}
	bootB2 := getIMBootstrap(t, srvB2, fetchCSRF(t, srvB2))
	if n := countPublicMsg(bootB2, msgText); n != 1 {
		t.Fatalf("expected node B2 to rehydrate 1 message after restart, got %d", n)
	}
	for _, g := range bootB2.Groups {
		if g.GroupID != "public" {
			continue
		}
		for _, m := range g.Messages {
			if m.Text == msgText && !m.SenderVerified {
				t.Fatalf("expected SenderVerified to persist across restart on node B2, got %+v", m)
			}
		}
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

func TestTwoNodePublicGroupImageEndToEndAndRestart(t *testing.T) {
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

	pubB, err := nodeB.ident.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	senderKeyB := base64.RawURLEncoding.EncodeToString(pubB)
	nodeA.privateMu.Lock()
	nodeA.initPublicRosterLocked()
	nodeA.publicRoster.merge(time.Now(), publicPeerEntry{
		PeerID:     nodeB.ident.PeerID,
		FabricIPv4: "100.64.9.3",
		SeenAt:     time.Now().Unix(),
		Trusted:    true,
		SenderKey:  senderKeyB,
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
		return dialer.DialContext(ctx, "tcp", lnB.Addr().String())
	}
	nodeA.privateMu.Unlock()

	srvA := httptest.NewServer(nodeA.Handler())
	defer srvA.Close()
	srvB := httptest.NewServer(nodeB.Handler())
	defer srvB.Close()

	csrfA := fetchCSRF(t, srvA)
	csrfB := fetchCSRF(t, srvB)

	// Build a noisy >70 KiB PNG so the test also verifies frames exceeding the 64 KiB gossip limit.
	img := image.NewRGBA(image.Rect(0, 0, 220, 140))
	for y := 0; y < 140; y++ {
		for x := 0; x < 220; x++ {
			img.SetRGBA(x, y, color.RGBA{
				R: uint8((x*37 + y*17) ^ (x * y)),
				G: uint8((x*13 + y*53) ^ (x + y*3)),
				B: uint8((x*71 + y*29) ^ (x*2 - y)),
				A: 255,
			})
		}
	}
	var pngBuf bytes.Buffer
	if err := png.Encode(&pngBuf, img); err != nil {
		t.Fatal(err)
	}
	rawPNG := pngBuf.Bytes()
	if len(rawPNG) <= 64*1024 {
		t.Fatalf("expected test PNG > 64 KiB to exercise large chat frame path, got %d bytes", len(rawPNG))
	}

	body, _ := json.Marshal(map[string]string{
		"group_id":    "public",
		"file_name":   "large.png",
		"caption":     "large image test",
		"data_base64": base64.StdEncoding.EncodeToString(rawPNG),
	})
	req, err := http.NewRequest(http.MethodPost, srvA.URL+"/api/desktop/im/groups/send-image", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Salp-CSRF", csrfA)
	resp, err := srvA.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST send-image status=%d", resp.StatusCode)
	}

	var gotMediaID string
	deadline := time.Now().Add(5 * time.Second)
	for {
		bootB := getIMBootstrap(t, srvB, csrfB)
		for _, g := range bootB.Groups {
			if g.GroupID != "public" {
				continue
			}
			for _, m := range g.Messages {
				if m.Image != nil && m.Text == "large image test" {
					gotMediaID = m.Image.ID
				}
			}
		}
		if gotMediaID != "" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for large image message on node B: %+v", bootB)
		}
		time.Sleep(50 * time.Millisecond)
	}

	// Verify Node B serves exact image bytes via /api/desktop/im/media/<id>.
	mReq, _ := http.NewRequest(http.MethodGet, srvB.URL+"/api/desktop/im/media/"+gotMediaID, nil)
	mReq.Header.Set("X-Salp-CSRF", csrfB)
	mResp, err := srvB.Client().Do(mReq)
	if err != nil {
		t.Fatal(err)
	}
	gotBytes, _ := io.ReadAll(mResp.Body)
	mResp.Body.Close()
	if mResp.StatusCode != http.StatusOK || !bytes.Equal(gotBytes, rawPNG) {
		t.Fatalf("media mismatch on node B: status=%d len=%d want=%d", mResp.StatusCode, len(gotBytes), len(rawPNG))
	}

	// Restart Node B and confirm metadata + bytes remain accessible.
	srvA.Close()
	srvB.Close()
	_ = nodeA.Close(ctx)
	_ = nodeB.Close(ctx)

	nodeB2, err := New(Config{Mode: "desktop", Role: "leaf", DataDir: dirB})
	if err != nil {
		t.Fatal(err)
	}
	defer nodeB2.Close(ctx)
	srvB2 := httptest.NewServer(nodeB2.Handler())
	defer srvB2.Close()
	csrfB2 := fetchCSRF(t, srvB2)
	mReq2, _ := http.NewRequest(http.MethodGet, srvB2.URL+"/api/desktop/im/media/"+gotMediaID, nil)
	mReq2.Header.Set("X-Salp-CSRF", csrfB2)
	mResp2, err := srvB2.Client().Do(mReq2)
	if err != nil {
		t.Fatal(err)
	}
	gotBytes2, _ := io.ReadAll(mResp2.Body)
	mResp2.Body.Close()
	if mResp2.StatusCode != http.StatusOK || !bytes.Equal(gotBytes2, rawPNG) {
		t.Fatalf("media mismatch after restart on node B2: status=%d len=%d want=%d", mResp2.StatusCode, len(gotBytes2), len(rawPNG))
	}
}
