package node

import (
	"context"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestNearbyWindow(t *testing.T) {
	oldRead, oldScan := readDesktopLANLinks, scanNearby
	defer func() { readDesktopLANLinks, scanNearby = oldRead, oldScan }()
	readDesktopLANLinks = func(context.Context) ([]desktopLANLink, error) { return []desktopLANLink{testLANLink()}, nil }
	entered := make(chan netip.Prefix, 1)
	scanNearby = func(ctx context.Context, p netip.Prefix) ([]netip.AddrPort, error) {
		entered <- p
		<-ctx.Done()
		return nil, ctx.Err()
	}
	d, err := New(Config{Mode: "desktop", DataDir: t.TempDir(), Role: "leaf"})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close(t.Context())
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	h := d.Handler()
	post := func(action, csrf string) int {
		r := httptest.NewRequestWithContext(ctx, "POST", "http://127.0.0.1/api/network/nearby", strings.NewReader(`{"action":"`+action+`"}`))
		r.RemoteAddr = "127.0.0.1:12345"
		r.Header.Set("X-Salp-CSRF", csrf)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	if post("scan", "") != 401 || post("announce", d.csrf) != 409 || post("invalid", d.csrf) != 400 {
		t.Fatal("discovery guard failed")
	}
	done := make(chan int, 1)
	go func() { done <- post("scan", d.csrf) }()
	select {
	case p := <-entered:
		if p.String() != "192.168.1.2/24" {
			t.Fatal(p)
		}
	case <-time.After(time.Second):
		t.Fatal("scan not started")
	}
	if post("scan", d.csrf) != 409 {
		t.Fatal("overlapping scans")
	}
	cancel()
	select {
	case status := <-done:
		if status != 503 || d.cancelDiscovery != nil {
			t.Fatal("window not released")
		}
	case <-time.After(time.Second):
		t.Fatal("cancel timed out")
	}
}

func TestNearbyStopsOnNetworkChange(t *testing.T) {
	old := readDesktopLANLinks
	defer func() { readDesktopLANLinks = old }()
	choice, err := selectLANInterface([]desktopLANLink{testLANLink()})
	if err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*desktopLANLink){
		"public":  func(l *desktopLANLink) { l.privateProfile = false },
		"adapter": func(l *desktopLANLink) { l.index++ },
		"prefix":  func(l *desktopLANLink) { l.addresses[0] = netip.MustParsePrefix("192.168.1.2/25") },
	} {
		t.Run(name, func(t *testing.T) {
			link := testLANLink()
			readDesktopLANLinks = func(context.Context) ([]desktopLANLink, error) { return []desktopLANLink{link}, nil }
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			if !stillSelected(ctx, choice) {
				t.Fatal("unchanged interface rejected")
			}
			change(&link)
			monitorLAN(ctx, cancel, choice, time.Millisecond)
			if ctx.Err() != context.Canceled {
				t.Fatal("discovery survived network change")
			}
		})
	}
}

func TestNearbyAnnouncementScope(t *testing.T) {
	oldRead, oldServe := readDesktopLANLinks, serveNearby
	defer func() { readDesktopLANLinks, serveNearby = oldRead, oldServe }()
	readDesktopLANLinks = func(context.Context) ([]desktopLANLink, error) { return []desktopLANLink{testLANLink()}, nil }
	calls := 0
	serveNearby = func(_ context.Context, p netip.Prefix, ep netip.AddrPort) error {
		calls++
		if p.String() != "192.168.1.2/24" || ep.String() != "192.168.1.2:11011" {
			t.Fatal("unexpected announcement scope")
		}
		return nil
	}
	d := &Node{cfg: Config{Mode: "desktop"}, fabric: loopbackOverlayBackend{}}
	for _, tc := range []struct {
		endpoint string
		want     int
	}{
		{"", 409}, {"192.168.1.4:11011", 409}, {"192.168.1.2:11011", 200},
	} {
		d.lanEndpoint = tc.endpoint
		req := httptest.NewRequest("POST", "/api/network/nearby", strings.NewReader(`{"action":"announce"}`))
		w := httptest.NewRecorder()
		d.handleNearby(w, req)
		if w.Code != tc.want || d.cancelDiscovery != nil {
			t.Fatalf("endpoint %s status %d", tc.endpoint, w.Code)
		}
	}
	if calls != 1 {
		t.Fatalf("announcement count %d", calls)
	}
}
