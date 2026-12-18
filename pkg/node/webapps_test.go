package node

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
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
	"time"

	"github.com/w3743/salp/pkg/appmgr"
	"github.com/w3743/salp/pkg/gateway"
	"github.com/w3743/salp/pkg/identity"
)

func TestSignedWebAppDesktopLifecycle(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := appmgr.Sign("hello", "1.0.0", "Hello", []byte("<h1>Hello Salp</h1>"), key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	setup := func() http.Handler {
		d := &Node{cfg: Config{Mode: "desktop"}, csrf: "local-console-secret", webApps: appmgr.NewStore(dir)}
		d.gateway = gateway.NewGateway(gateway.Config{ConsoleHandler: d.consoleMux(), InstalledApp: d.serveInstalledWebApp})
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
	const app = "http://hello.salp.localhost:7000"
	open := capture("GET", "/apps/open/hello", "", "", nil)
	expect(open, 303)
	if got := open.Header().Get("Location"); got != app+"/" {
		t.Fatalf("wrong isolated app origin: %q", got)
	}
	request := func(target, remote string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", target, nil)
		r.RemoteAddr = remote
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	page := request(app+"/", "127.0.0.1:12345")
	expect(page, 200)
	if page.Body.String() != "<h1>Hello Salp</h1>" || !strings.Contains(page.Header().Get("Content-Security-Policy"), "script-src 'none'") {
		t.Fatal("unexpected app content or CSP")
	}
	theme := request(app+"/_salp/theme.css", "127.0.0.1:12345")
	expect(theme, 200)
	if !strings.Contains(theme.Body.String(), "prefers-color-scheme: dark") || theme.Body.Len() >= 1024 {
		t.Fatalf("invalid or oversized theme: %d bytes", theme.Body.Len())
	}
	expect(request(app+"/", "192.0.2.1:12345"), 404)
	expect(request(app+"/apps/", "127.0.0.1:12345"), 404)
	expect(request("http://unknown.salp.localhost:7000/_salp/theme.css", "127.0.0.1:12345"), 404)
	form := url.Values{"csrf": {"local-console-secret"}, "id": {"hello"}, "action": {"disable"}}
	state := func(origin string) *httptest.ResponseRecorder {
		return capture("POST", "/apps/state", origin, "application/x-www-form-urlencoded", strings.NewReader(form.Encode()))
	}
	expect(state(""), 403)
	expect(state(host), 303)
	h = setup()
	expect(capture("GET", "/apps/open/hello", "", "", nil), 404)
	expect(request(app+"/", "127.0.0.1:12345"), 404)
	form.Set("action", "enable")
	expect(state(host), 303)
	expect(request(app+"/", "127.0.0.1:12345"), 200)
	expect(capture("POST", "/apps/remove", host, "application/x-www-form-urlencoded", strings.NewReader(form.Encode())), 303)
	expect(capture("GET", "/apps/open/hello", "", "", nil), 404)
	expect(request(app+"/", "127.0.0.1:12345"), 404)
	if _, err := appmgr.NewStore(dir).Open("hello"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("app remained on disk: %v", err)
	}
}

func TestAppRegistryDedicatedTrust(t *testing.T) {
	generate := func() ([]string, []ed25519.PrivateKey) {
		t.Helper()
		var roots []string
		var keys []ed25519.PrivateKey
		for i := 0; i < 3; i++ {
			pub, key, err := ed25519.GenerateKey(nil)
			if err != nil {
				t.Fatal(err)
			}
			roots = append(roots, base64.RawURLEncoding.EncodeToString(pub))
			keys = append(keys, key)
		}
		return roots, keys
	}
	catalog, catalogKeys := generate()
	admission, admissionKeys := generate()
	release, releaseKeys := generate()
	cfg := Config{
		AppRegistryURL:       "https://example.org/registry.json",
		UpdateRootPublicKeys: release,
	}
	network := identity.NewTrustStore()
	for _, k := range admissionKeys {
		if err := network.AddRoot(k.Public().(ed25519.PublicKey)); err != nil {
			t.Fatal(err)
		}
	}
	for _, roots := range [][]string{nil, admission, release, {catalog[0], catalog[0], catalog[1]}, {"malformed"}} {
		cfg.AppRegistryRootPublicKeys = roots
		if _, err := configureAppRegistryTrust(cfg, network); err == nil {
			t.Fatalf("accepted invalid or overlapping catalog roots: %v", roots)
		}
	}
	cfg.AppRegistryRootPublicKeys = catalog
	store, err := configureAppRegistryTrust(cfg, network)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	r := appmgr.SignedRegistry{Registry: appmgr.Registry{Format: 1, Expires: now.Add(time.Hour).Unix()}}
	payload, err := r.Registry.SigningBytes()
	if err != nil {
		t.Fatal(err)
	}
	sign := func(keys []ed25519.PrivateKey) {
		r.Signatures = [][]byte{ed25519.Sign(keys[0], payload), ed25519.Sign(keys[1], payload)}
	}
	for _, keys := range [][]ed25519.PrivateKey{admissionKeys, releaseKeys} {
		sign(keys)
		if err := appmgr.VerifyRegistry(r, store, now); err == nil {
			t.Fatal("accepted a registry signed by a different authority")
		}
	}
	sign(catalogKeys)
	if err := appmgr.VerifyRegistry(r, store, now); err != nil {
		t.Fatal(err)
	}
}
