package im

import (
	"bufio"
	"compress/gzip"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestWorkspaceAssetsAndBudget(t *testing.T) {
	s := NewService(nil)
	size := 0
	for _, p := range []string{"/", "/assets/im.css", "/assets/im.js"} {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("GET", p, nil)
		r.Header.Set("Accept-Encoding", "gzip")
		s.ServeWorkspace(w, r)
		if w.Code != 200 || w.Header().Get("Content-Encoding") != "gzip" || strings.Contains(w.Header().Get("Content-Security-Policy"), "unsafe-inline") {
			t.Fatalf("%s: %d %v", p, w.Code, w.Header())
		}
		z, err := gzip.NewReader(w.Body)
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(z)
		_ = z.Close()
		if err != nil || string(data) != string(uiAssets[p].raw) {
			t.Fatalf("invalid gzip for %s: %v", p, err)
		}
		if strings.Contains(string(data), "innerHTML") {
			t.Fatalf("unsafe rendering in %s", p)
		}
		size += len(uiAssets[p].zipped)
	}
	t.Logf("workspace gzip total: %d bytes", size)
	if size >= 20000 {
		t.Fatal("workspace exceeds 20 kB gzip budget")
	}
}

func TestWorkspaceEventsAndSnapshot(t *testing.T) {
	s := NewService(nil)
	server := httptest.NewServer(http.HandlerFunc(s.ServeWorkspace))
	defer server.Close()
	client := &http.Client{Timeout: 3 * time.Second}
	res, err := client.Get(server.URL + "/api/events")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	reader := bufio.NewReader(res.Body)
	event := func() {
		t.Helper()
		for _, expected := range []string{"event: state\n", "data: changed\n", "\n"} {
			got, err := reader.ReadString('\n')
			if err != nil || got != expected {
				t.Fatalf("unexpected event %q: %v", got, err)
			}
		}
	}
	event()
	if _, err := s.CreateGroup("group-1", "chat test"); err != nil {
		t.Fatal(err)
	}
	event()
	v := httptest.NewRecorder()
	s.ServeWorkspace(v, httptest.NewRequest("GET", "/api/bootstrap", nil))
	if !strings.Contains(v.Body.String(), `"group_id":"group-1"`) || strings.Contains(v.Body.String(), "EpochKey") || !strings.Contains(v.Body.String(), `"offline_ready":false`) {
		t.Fatal(v.Body.String())
	}
}

func TestWorkspaceDoesNotExposeGroupCiphertextOnlyAPI(t *testing.T) {
	s := NewService(nil)
	w := httptest.NewRecorder()
	s.ServeWorkspace(w, httptest.NewRequest("POST", "/api/groups/send", strings.NewReader("{}")))
	if w.Code != http.StatusNotFound {
		t.Fatalf("got %d", w.Code)
	}
}
