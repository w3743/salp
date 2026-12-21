package im

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/w3743/salp/pkg/identity"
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

func TestTerminalIMGroupSend(t *testing.T) {
	ident, err := identity.GenerateNodeIdentity()
	if err != nil {
		t.Fatal(err)
	}
	s := NewService(ident)
	if _, err := s.CreateGroup("group-1", "chat test"); err != nil {
		t.Fatal(err)
	}
	// Reject empty text.
	wBad := httptest.NewRecorder()
	reqBad := httptest.NewRequest(http.MethodPost, "/groups/send", bytes.NewBufferString(`{"group_id":"group-1","text":"   "}`))
	s.ServeTerminal(wBad, reqBad)
	if wBad.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for empty text, got %d: %s", wBad.Code, wBad.Body.String())
	}
	// Send valid message.
	wSend := httptest.NewRecorder()
	reqSend := httptest.NewRequest(http.MethodPost, "/groups/send", bytes.NewBufferString(`{"group_id":"group-1","text":"hello group"}`))
	s.ServeTerminal(wSend, reqSend)
	if wSend.Code != http.StatusOK || !strings.Contains(wSend.Body.String(), `"ok":true`) {
		t.Fatalf("expected 200 ok for group send, got %d: %s", wSend.Code, wSend.Body.String())
	}
	// Message appears in bootstrap snapshot with verified sender.
	wBoot := httptest.NewRecorder()
	s.ServeTerminal(wBoot, httptest.NewRequest(http.MethodGet, "/bootstrap", nil))
	if wBoot.Code != http.StatusOK || !strings.Contains(wBoot.Body.String(), `"text":"hello group"`) || !strings.Contains(wBoot.Body.String(), `"sender_verified":true`) {
		t.Fatalf("expected verified sent message in bootstrap, got %d: %s", wBoot.Code, wBoot.Body.String())
	}
}
