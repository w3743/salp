package node

import (
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/w3743/salp/pkg/identity"
	"github.com/w3743/salp/pkg/netauth"
)

func TestNodeJoinInviteDialectSignedAnnotation(t *testing.T) {
	n, err := New(Config{Mode: "desktop", Role: "leaf", DataDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = n.Close(t.Context()) })
	join := func(invite string) map[string]any {
		t.Helper()
		r := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/join?dry_run=true", strings.NewReader(`{"invite":`+jsonString(invite)+`}`))
		r.RemoteAddr = "127.0.0.1:10101"
		r.Header.Set("X-Salp-CSRF", n.csrf)
		w := httptest.NewRecorder()
		n.Handler().ServeHTTP(w, r)
		if w.Code != http.StatusOK {
			t.Fatalf("join %q: got %d: %s", invite, w.Code, w.Body.String())
		}
		var out map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return out
	}
	short, err := netauth.EncodeJoinInviteShort(netauth.JoinInvite{
		InviteID: hex.EncodeToString([]byte("invite-1")),
		Token:    hex.EncodeToString([]byte("token-1")),
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := join(short); got["signed"] != true {
		t.Fatalf("netauth short INV4 not signed: %v", got)
	}
	tok := identity.InviteToken{
		NetworkID: "net-1",
		InviteID:  "invite-2",
		Token:     "token-2",
		ExpiresAt: time.Now().Add(time.Hour).Unix(),
	}
	idCode, err := identity.EncodeInviteCode(tok)
	if err != nil {
		t.Fatal(err)
	}
	if got := join(idCode); got["signed"] != false {
		t.Fatalf("identity INV3 not reported unsigned: %v", got)
	}
}

func jsonString(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}
