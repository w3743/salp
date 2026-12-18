package node

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/w3743/salp/pkg/gateway"
	"github.com/w3743/salp/pkg/pluginhost/webapp"
)

func TestSignedWebAppDesktopLifecycle(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := webapp.Sign("hello", "1.0.0", "Hello", []byte("<h1>Hello Salp</h1>"), key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	setup := func() http.Handler {
		d := &Node{cfg: Config{Mode: "desktop"}, csrf: "local-console-secret", webApps: webapp.NewStore(dir)}
		d.gateway = gateway.NewGateway(gateway.Config{ConsoleHandler: d.consoleMux()})
		return d.Handler()
	}
	h := setup()
	const host = "http://127.0.0.1:7000"
	capture := func(method, path, origin, contentType string, body io.Reader) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, host+path, body)
		r.RemoteAddr = "127.0.0.1:12345"
		if origin != "" {
			r.Header.Set("Origin", origin)
		}
		if contentType != "" {
			r.Header.Set("Content-Type", contentType)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	install := func(packageBytes []byte, publisher, csrf, origin string) *httptest.ResponseRecorder {
		t.Helper()
		var b bytes.Buffer
		m := multipart.NewWriter(&b)
		f, err := m.CreateFormFile("package", "hello.salp-web.json")
		if err != nil {
			t.Fatal(err)
		}
		if _, err = f.Write(packageBytes); err != nil {
			t.Fatal(err)
		}
		if err = m.WriteField("publisher", publisher); err != nil {
			t.Fatal(err)
		}
		if err = m.WriteField("csrf", csrf); err != nil {
			t.Fatal(err)
		}
		if err = m.Close(); err != nil {
			t.Fatal(err)
		}
		return capture("POST", "/apps/install", origin, m.FormDataContentType(), &b)
	}
	expect := func(w *httptest.ResponseRecorder, code int) {
		t.Helper()
		if w.Code != code {
			t.Fatalf("status %d want %d: %s", w.Code, code, w.Body)
		}
	}
	publisher := hex.EncodeToString(pub)
	expect(capture("GET", "/apps/open/hello", "", "", nil), 404)
	expect(install(raw, publisher, "no", host), 403)
	expect(install(raw, publisher, "local-console-secret", "http://example.com"), 403)
	expect(install(bytes.Replace(raw, []byte("1.0.0"), []byte("1.0.1"), 1), publisher, "local-console-secret", host), 400)
	expect(install(raw, strings.Repeat("00", 32), "local-console-secret", host), 400)
	expect(install(raw, publisher, "local-console-secret", host), 303)
	expect(install(raw, publisher, "local-console-secret", host), 409)
	h = setup() // Reopen from the same desktop profile.
	list := capture("GET", "/apps/", "", "", nil)
	expect(list, 200)
	if !strings.Contains(list.Body.String(), "/apps/open/hello") {
		t.Fatal("installed app not listed")
	}
	open := capture("GET", "/apps/open/hello", "", "", nil)
	expect(open, 200)
	if body := open.Body.String(); !strings.Contains(body, "<iframe sandbox") || !strings.Contains(body, "&lt;h1&gt;Hello Salp&lt;/h1&gt;") {
		t.Fatalf("app is not in a sandbox: %s", body)
	}
	policy := open.Header().Get("Content-Security-Policy")
	if !strings.Contains(policy, "default-src 'none'") {
		t.Fatal("missing restrictive browser policy")
	}
	form := url.Values{"csrf": {"local-console-secret"}, "id": {"hello"}}
	expect(capture("POST", "/apps/remove", host, "application/x-www-form-urlencoded", strings.NewReader(form.Encode())), 303)
	expect(capture("GET", "/apps/open/hello", "", "", nil), 404)
	if _, err := webapp.NewStore(dir).Open("hello"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("app remained on disk: %v", err)
	}
}
