package tui

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func testPNGBytes(w, h int) []byte {
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			img.SetRGBA(x, y, color.RGBA{R: uint8(x * 16), G: uint8(y * 16), B: 180, A: 255})
		}
	}
	var buf bytes.Buffer
	_ = png.Encode(&buf, img)
	return buf.Bytes()
}

func TestRenderImageHalfBlocks(t *testing.T) {
	raw := testPNGBytes(20, 10)
	lines, err := RenderImageHalfBlocks(raw, 16, 6)
	if err != nil {
		t.Fatalf("RenderImageHalfBlocks: %v", err)
	}
	if len(lines) == 0 || len(lines) > 6 {
		t.Fatalf("unexpected row count: %d", len(lines))
	}
	for i, ln := range lines {
		if !strings.Contains(ln, "\x1b[38;2;") || !strings.Contains(ln, "\x1b[48;2;") || !strings.Contains(ln, "▀") {
			t.Fatalf("row %d missing truecolor half-block escapes: %q", i, ln)
		}
		if w := displayWidth(ln); w != 16 {
			t.Fatalf("row %d display width = %d, want 16", i, w)
		}
	}
}

func TestChatBubbleRendersImageAndSlashCommandSends(t *testing.T) {
	raw := testPNGBytes(12, 8)
	imgPath := filepath.Join(t.TempDir(), "pic.png")
	if err := os.WriteFile(imgPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	const mediaID = "0123456789abcdef0123456789abcdef"
	sent := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/desktop/im/groups/send-image":
			var req map[string]string
			_ = json.NewDecoder(r.Body).Decode(&req)
			if req["group_id"] == "public" && req["file_name"] == "pic.png" && req["caption"] == "hi" && req["data_base64"] != "" {
				sent = true
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
		case "/api/desktop/im/bootstrap":
			_ = json.NewEncoder(w).Encode(IMBootstrap{
				Self: "me",
				Groups: []IMGroup{{
					GroupID: "public",
					Name:    "Public",
					Epoch:   1,
					Messages: []IMMessage{{
						Sender: "alice",
						Text:   "hi",
						Image:  &IMImage{ID: mediaID, FileName: "pic.png", MimeType: "image/png", Width: 12, Height: 8, Size: len(raw)},
						SentAt: time.Now().Unix(),
					}},
				}},
			})
		case "/api/desktop/im/media/" + mediaID:
			w.Header().Set("Content-Type", "image/png")
			_, _ = w.Write(raw)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	client, err := NewClient(srv.URL, "")
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	app := NewApp(client, &out, LangZH)
	app.width, app.height = 100, 32
	app.refreshIM(context.Background())

	app.execSlash(context.Background(), "/img "+imgPath+" hi")
	if !sent {
		t.Fatalf("expected /img slash command to POST /api/desktop/im/groups/send-image, toast=%q", app.toast)
	}

	rendered := strings.Join(renderModernChat(app, 100, 26), "\n")
	if !strings.Contains(rendered, "pic.png") || !strings.Contains(rendered, "12x8") {
		t.Fatalf("expected chat view to include image metadata, got:\n%s", rendered)
	}
	if !strings.Contains(rendered, "\x1b[38;2;") || !strings.Contains(rendered, "▀") {
		t.Fatalf("expected chat bubble to render truecolor half-block thumbnail")
	}
	if !strings.Contains(rendered, "[图片]") {
		t.Fatalf("expected sidebar preview to show [图片] tag")
	}
}

func TestImageCacheBoundsAndNewestFirst(t *testing.T) {
	raw := testPNGBytes(8, 6)
	var fetchedOrder []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := strings.TrimPrefix(r.URL.Path, "/api/desktop/im/media/")
		fetchedOrder = append(fetchedOrder, id)
		w.Header().Set("Content-Type", "image/png")
		_, _ = w.Write(raw)
	}))
	defer srv.Close()

	client, err := NewClient(srv.URL, "")
	if err != nil {
		t.Fatal(err)
	}
	app := NewApp(client, &bytes.Buffer{}, LangZH)

	// Pre-populate cache to capacity and verify eviction + rendered line pruning.
	oldestID := "img-000"
	for i := 0; i < maxCachedImages; i++ {
		id := fmt.Sprintf("img-%03d", i)
		app.imgBytes[id] = raw
		app.imgOrder = append(app.imgOrder, id)
		app.imgLines[id+":10:4"] = []string{"cached"}
	}

	msgs := make([]IMMessage, 6)
	for i := range msgs {
		msgs[i] = IMMessage{
			Sender: "alice",
			Image:  &IMImage{ID: fmt.Sprintf("new-%d", i), FileName: "p.png", Width: 8, Height: 6},
			SentAt: int64(i + 1),
		}
	}
	app.imState = IMBootstrap{
		Groups: []IMGroup{{GroupID: "public", Messages: msgs}},
	}
	app.fetchMissingImages(context.Background())

	if len(fetchedOrder) != 4 {
		t.Fatalf("expected 4 fetches per refresh, got %d (%v)", len(fetchedOrder), fetchedOrder)
	}
	if fetchedOrder[0] != "new-5" || fetchedOrder[3] != "new-2" {
		t.Fatalf("expected newest-first fetch order [new-5..new-2], got %v", fetchedOrder)
	}
	if len(app.imgBytes) != maxCachedImages || len(app.imgOrder) != maxCachedImages {
		t.Fatalf("expected cache capped at %d, got bytes=%d order=%d", maxCachedImages, len(app.imgBytes), len(app.imgOrder))
	}
	if _, ok := app.imgBytes[oldestID]; ok {
		t.Fatalf("expected oldest image %s to be evicted", oldestID)
	}
	if _, ok := app.imgLines[oldestID+":10:4"]; ok {
		t.Fatalf("expected cached render lines for evicted image %s to be pruned", oldestID)
	}

	// Verify cachedImageLines bounds render cache size.
	app.imgLines = make(map[string][]string, maxCachedImageRenders)
	for i := 0; i < maxCachedImageRenders; i++ {
		app.imgLines[fmt.Sprintf("dummy:%d:4", i)] = []string{"x"}
	}
	lines := app.cachedImageLines(&IMImage{ID: "new-5"}, 12, 4)
	if len(lines) == 0 {
		t.Fatalf("expected rendered lines for cached image")
	}
	if len(app.imgLines) != 1 {
		t.Fatalf("expected render cache reset when full (len=1), got %d", len(app.imgLines))
	}
}
