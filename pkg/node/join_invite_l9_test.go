package node

import (
	"encoding/base64"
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

func TestNodeJoinInviteIdentityINV4FallthroughAndTamper(t *testing.T) {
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
			t.Fatalf("join: got %d: %s", w.Code, w.Body.String())
		}
		var out map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return out
	}
	tok := identity.InviteToken{
		NetworkID: "net-1",
		InviteID:  "invite-4",
		Token:     "token-4",
		ExpiresAt: time.Now().Add(time.Hour).Unix(),
	}
	inv4, err := identity.EncodeInviteCodeShort(tok)
	if err != nil {
		t.Fatal(err)
	}
	// The identity-layer INV4 JSON dialect must fall through the netauth
	// branch and still be reported unsigned.
	if got := join(inv4); got["signed"] != false || got["invite_id"] != "invite-4" {
		t.Fatalf("identity INV4 fallthrough = %v", got)
	}
	// Tampered expiry: extend ExpiresAt in the payload and re-encode; the
	// response must still expose the invite as unsigned (spec §3.1 L9).
	prefix, payload, _ := strings.Cut(inv4, ":")
	raw, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	m["expires_at"] = float64(time.Now().Add(48 * time.Hour).Unix())
	tampered, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	if got := join(prefix + ":" + base64.RawURLEncoding.EncodeToString(tampered)); got["signed"] != false {
		t.Fatalf("tampered identity invite not signed:false: %v", got)
	}
}
