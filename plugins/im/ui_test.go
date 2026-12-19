package im

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestTerminalIMSnapshot(t *testing.T) {
	s := NewService(nil)
	if _, err := s.CreateGroup("group-1", "chat test"); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	s.ServeTerminal(w, httptest.NewRequest("GET", "/bootstrap", nil))
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"group_id":"group-1"`) || strings.Contains(w.Body.String(), "EpochKey") {
		t.Fatal(w.Body.String())
	}
	for _, path := range []string{"/", "/assets/im.js", "/groups/send"} {
		w := httptest.NewRecorder()
		s.ServeTerminal(w, httptest.NewRequest("GET", path, nil))
		if w.Code != http.StatusNotFound {
			t.Errorf("%s: %d", path, w.Code)
		}
	}
}
