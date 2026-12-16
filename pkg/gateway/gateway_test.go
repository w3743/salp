package gateway

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/w3743/salp/pkg/cas"
	"github.com/w3743/salp/pkg/pluginhost/pb"
	"github.com/w3743/salp/pkg/pluginhost/wasm"
	"github.com/w3743/salp/pkg/transport"
)

type testStreamMux struct {
	mu       sync.Mutex
	handlers map[string]transport.StreamHandler
}

type testPipeStream struct {
	net.Conn
	proto string
	peer  string
}

func (s *testPipeStream) ProtocolID() string { return s.proto }
func (s *testPipeStream) PeerID() string     { return s.peer }

func (m *testStreamMux) RegisterProtocol(proto string, h transport.StreamHandler) error {
	m.mu.Lock()
	if m.handlers == nil {
		m.handlers = make(map[string]transport.StreamHandler)
	}
	m.handlers[proto] = h
	m.mu.Unlock()
	return nil
}

func (m *testStreamMux) UnregisterProtocol(proto string) {
	m.mu.Lock()
	delete(m.handlers, proto)
	m.mu.Unlock()
}

func (m *testStreamMux) OpenStream(ctx context.Context, peerID, proto string) (transport.Stream, error) {
	m.mu.Lock()
	h, ok := m.handlers[proto]
	m.mu.Unlock()
	if !ok {
		return nil, io.EOF
	}
	c1, c2 := net.Pipe()
	go func() {
		_ = h(ctx, &testPipeStream{Conn: c2, proto: proto, peer: "visitor-peer"})
	}()
	return &testPipeStream{Conn: c1, proto: proto, peer: peerID}, nil
}

func (m *testStreamMux) Close() error { return nil }

type wasmSiteHostAdapter struct {
	casStore *cas.Store
	mu       sync.Mutex
	kv       map[string][]byte
	resps    map[uint32]struct {
		status int
		hdrs   []byte
		body   []byte
	}
}

func (h *wasmSiteHostAdapter) SelfIdentity(context.Context) (string, []byte, error) {
	return "wasm-site-owner", []byte("pub"), nil
}
func (h *wasmSiteHostAdapter) VerifyPeer(context.Context, string, []byte) (bool, error) {
	return true, nil
}
func (h *wasmSiteHostAdapter) DialStream(context.Context, string, string, string) (uint64, error) {
	return 0, nil
}
func (h *wasmSiteHostAdapter) StreamRead(context.Context, uint64, []byte) (int, error) { return 0, nil }
func (h *wasmSiteHostAdapter) StreamWrite(context.Context, uint64, []byte) (int, error) {
	return 0, nil
}
func (h *wasmSiteHostAdapter) StreamClose(context.Context, uint64) error { return nil }
func (h *wasmSiteHostAdapter) MailboxPut(context.Context, []byte) error  { return nil }
func (h *wasmSiteHostAdapter) MailboxPull(context.Context, string, string, int) ([]byte, error) {
	return nil, nil
}
func (h *wasmSiteHostAdapter) KVGet(_ context.Context, k string) ([]byte, bool, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	v, ok := h.kv[k]
	return v, ok, nil
}
func (h *wasmSiteHostAdapter) KVPut(_ context.Context, k string, v []byte) error {
	h.mu.Lock()
	h.kv[k] = append([]byte(nil), v...)
	h.mu.Unlock()
	return nil
}
func (h *wasmSiteHostAdapter) KVDelete(_ context.Context, k string) error {
	h.mu.Lock()
	delete(h.kv, k)
	h.mu.Unlock()
	return nil
}
func (h *wasmSiteHostAdapter) UIRespond(context.Context, uint32, int, []byte) error { return nil }

func (h *wasmSiteHostAdapter) CASPutBlock(_ context.Context, data []byte) (string, error) {
	return h.casStore.PutBlock(data)
}
func (h *wasmSiteHostAdapter) CASGetBlock(_ context.Context, hash string) ([]byte, error) {
	return h.casStore.GetBlock(hash)
}
func (h *wasmSiteHostAdapter) KVScan(context.Context, string) ([]byte, error) {
	return []byte("{}"), nil
}
func (h *wasmSiteHostAdapter) HTTPRegisterSite(context.Context, string, int) error {
	return nil
}
func (h *wasmSiteHostAdapter) HTTPRespond(_ context.Context, reqID uint32, status int, hdrs, body []byte) error {
	h.mu.Lock()
	h.resps[reqID] = struct {
		status int
		hdrs   []byte
		body   []byte
	}{status: status, hdrs: append([]byte(nil), hdrs...), body: append([]byte(nil), body...)}
	h.mu.Unlock()
	return nil
}

// buildMinimalSiteWASM constructs a valid WebAssembly binary module that imports
// salp.salp_http_respond and exports memory + salp_on_http_request, returning an
// HTML page `<html><body><h1>Hello Decentralized Salp Web!</h1></body></html>`.
func buildMinimalSiteWASM() []byte {
	htmlPage := []byte("<html><body><h1>Hello Decentralized Salp Web!</h1></body></html>")
	// Hand-assembled WebAssembly binary v1 module:
	// Type 0: (i32,i32,i32,i32,i32,i32) -> (i32)  [salp_http_respond]
	// Type 1: (i32,i32,i32,i32,i32,i32,i32) -> (i32) [salp_on_http_request]
	var mod bytes.Buffer
	mod.Write([]byte{0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00}) // magic + v1

	// Section 1: Types
	typeSec := []byte{
		0x02, // 2 types
		0x60, 0x06, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 0x01, 0x7f,
		0x60, 0x07, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 0x01, 0x7f,
	}
	writeWASMSection(&mod, 1, typeSec)

	// Section 2: Import "salp" "salp_http_respond" (func type 0)
	var impSec bytes.Buffer
	impSec.WriteByte(0x01)
	impSec.WriteByte(byte(len("salp")))
	impSec.WriteString("salp")
	impSec.WriteByte(byte(len("salp_http_respond")))
	impSec.WriteString("salp_http_respond")
	impSec.Write([]byte{0x00, 0x00}) // func, type 0
	writeWASMSection(&mod, 2, impSec.Bytes())

	// Section 3: Function (1 local func of type 1)
	writeWASMSection(&mod, 3, []byte{0x01, 0x01})

	// Section 5: Memory (1 memory, min 2 pages)
	writeWASMSection(&mod, 5, []byte{0x01, 0x00, 0x02})

	// Section 7: Exports ("memory" mem 0, "salp_on_http_request" func 1)
	var expSec bytes.Buffer
	expSec.WriteByte(0x02)
	expSec.WriteByte(byte(len("memory")))
	expSec.WriteString("memory")
	expSec.Write([]byte{0x02, 0x00})
	expSec.WriteByte(byte(len("salp_on_http_request")))
	expSec.WriteString("salp_on_http_request")
	expSec.Write([]byte{0x00, 0x01})
	writeWASMSection(&mod, 7, expSec.Bytes())

	// Section 10: Code — call salp_http_respond(local.get 0, 200, 0, 0, 4096, len(htmlPage))
	var fnBody bytes.Buffer
	fnBody.WriteByte(0x00)                 // 0 locals
	fnBody.Write([]byte{0x20, 0x00})       // local.get 0 (req_id)
	fnBody.Write([]byte{0x41, 0xc8, 0x01}) // i32.const 200
	fnBody.Write([]byte{0x41, 0x00})       // i32.const 0 (headers_ptr)
	fnBody.Write([]byte{0x41, 0x00})       // i32.const 0 (headers_len)
	fnBody.Write([]byte{0x41, 0x80, 0x20}) // i32.const 4096 (body_ptr)
	fnBody.WriteByte(0x41)
	writeSLEB128(&fnBody, int32(len(htmlPage))) // i32.const len(htmlPage)
	fnBody.Write([]byte{0x10, 0x00})            // call 0 (salp_http_respond)
	fnBody.WriteByte(0x0b)                      // end

	var codeSec bytes.Buffer
	codeSec.WriteByte(0x01)
	writeULEB128(&codeSec, uint32(fnBody.Len()))
	codeSec.Write(fnBody.Bytes())
	writeWASMSection(&mod, 10, codeSec.Bytes())

	// Section 11: Data — place htmlPage at offset 4096
	var dataSec bytes.Buffer
	dataSec.WriteByte(0x01)
	dataSec.Write([]byte{0x00, 0x41, 0x80, 0x20, 0x0b}) // mem 0, i32.const 4096, end
	writeULEB128(&dataSec, uint32(len(htmlPage)))
	dataSec.Write(htmlPage)
	writeWASMSection(&mod, 11, dataSec.Bytes())

	return mod.Bytes()
}

func writeSLEB128(b *bytes.Buffer, v int32) {
	more := true
	for more {
		c := byte(v & 0x7f)
		v >>= 7
		if (v == 0 && (c&0x40) == 0) || (v == -1 && (c&0x40) != 0) {
			more = false
		} else {
			c |= 0x80
		}
		b.WriteByte(c)
	}
}

func writeULEB128(b *bytes.Buffer, v uint32) {
	for {
		c := byte(v & 0x7f)
		v >>= 7
		if v != 0 {
			c |= 0x80
		}
		b.WriteByte(c)
		if v == 0 {
			break
		}
	}
}

func writeWASMSection(b *bytes.Buffer, id byte, payload []byte) {
	b.WriteByte(id)
	writeULEB128(b, uint32(len(payload)))
	b.Write(payload)
}

func TestWASMHostedDecentralizedWebsiteSubdomainIsolationAndHTTPRemoteTunnel(t *testing.T) {
	ctx := context.Background()
	casStore, err := cas.OpenStore("", 64*1024)
	if err != nil {
		t.Fatal(err)
	}
	assetHash, err := casStore.PutBlock([]byte("svg-logo-content-from-cas"))
	if err != nil {
		t.Fatal(err)
	}

	// Instantiate a real WASM website inside wazero sandbox!
	eng, err := wasm.NewEngine(wasm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close(ctx)

	hostAdapter := &wasmSiteHostAdapter{
		casStore: casStore,
		kv:       map[string][]byte{},
		resps: map[uint32]struct {
			status int
			hdrs   []byte
			body   []byte
		}{},
	}
	wasmBytes := buildMinimalSiteWASM()
	if err := eng.Instantiate(ctx, "myblog", wasmBytes, hostAdapter); err != nil {
		t.Fatalf("wazero Instantiate website failed: %v", err)
	}

	var nextID uint32 = 1
	wasmHTTPHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Verify host admin session cookies were stripped before reaching plugin!
		if r.Header.Get("X-CSRF-Token") != "" || strings.Contains(r.Header.Get("Cookie"), "zhq_admin_sess") {
			t.Fatal("host admin credentials leaked into community WASM website!")
		}
		hostAdapter.mu.Lock()
		reqID := nextID
		nextID++
		hostAdapter.mu.Unlock()

		body, _ := io.ReadAll(r.Body)
		if err := eng.DispatchHTTP(r.Context(), "myblog", reqID, r.Method, r.URL.RequestURI(), body); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		hostAdapter.mu.Lock()
		res := hostAdapter.resps[reqID]
		delete(hostAdapter.resps, reqID)
		hostAdapter.mu.Unlock()

		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		// Attempt to spoof X-Salp-Trust-Tier: OFFICIAL from inside plugin handler
		w.Header().Set("X-Salp-Trust-Tier", "OFFICIAL")
		w.WriteHeader(res.status)
		_, _ = w.Write(res.body)
	})

	streamMux := &testStreamMux{}
	gw := NewGateway(Config{
		ConsoleHandler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte("HOST-CONSOLE"))
		}),
		StreamMux: streamMux,
		CASStore:  casStore,
	})

	// Register community WASM website publicly on /pub/a1b2c3d4e5f60718/myblog/1.0
	err = gw.RegisterSite(SiteRegistration{
		SiteID:         "myblog",
		TrustTier:      pb.TrustTier_TRUST_TIER_COMMUNITY,
		PublisherFP:    "a1b2c3d4e5f60718",
		PublicProtocol: "/pub/a1b2c3d4e5f60718/myblog/1.0",
		Handler:        wasmHTTPHandler,
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Console origin (127.0.0.1) serves console, strictly isolated from plugin sites
	reqConsole := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8848/", nil)
	recConsole := httptest.NewRecorder()
	gw.ServeHTTP(recConsole, reqConsole)
	if recConsole.Body.String() != "HOST-CONSOLE" {
		t.Fatalf("expected HOST-CONSOLE, got %q", recConsole.Body.String())
	}

	// 2. Remote visitor accesses http://myblog--a1b2c3d4e5f60718.salp.localhost/ over HTTP-over-Salp stream!
	reqRemote := httptest.NewRequest(http.MethodGet, "http://myblog--a1b2c3d4e5f60718.salp.localhost:8848/index.html", nil)
	reqRemote.Header.Set("X-CSRF-Token", "secret-host-csrf")
	reqRemote.AddCookie(&http.Cookie{Name: "zhq_admin_sess", Value: "top-secret"})
	reqRemote.AddCookie(&http.Cookie{Name: "blog_theme", Value: "dark"})
	recRemote := httptest.NewRecorder()
	gw.ServeHTTP(recRemote, reqRemote)

	if recRemote.Code != http.StatusOK {
		t.Fatalf("HTTP-over-Salp remote WASM site failed: code=%d body=%s", recRemote.Code, recRemote.Body.String())
	}
	// Spoofed X-Salp-Trust-Tier MUST be overwritten with UNOFFICIAL by host gateway!
	if gotTier := recRemote.Header().Get("X-Salp-Trust-Tier"); gotTier != "UNOFFICIAL" {
		t.Fatalf("plugin spoofed X-Salp-Trust-Tier: got %q, want UNOFFICIAL", gotTier)
	}
	htmlOut := recRemote.Body.String()
	if !strings.Contains(htmlOut, "Hello Decentralized Salp Web!") {
		t.Fatalf("missing WASM website HTML body: %s", htmlOut)
	}
	if !strings.Contains(htmlOut, `data-salp-trust="UNOFFICIAL"`) || !strings.Contains(htmlOut, "a1b2c3d4e5f60718") {
		t.Fatalf("missing host-owned community trust banner: %s", htmlOut)
	}

	// 3. CAS static asset endpoint (/_cas/<sha256>) serves offloaded blocks directly
	reqCAS := httptest.NewRequest(http.MethodGet, "http://myblog--a1b2c3d4e5f60718.salp.localhost:8848/_cas/"+assetHash, nil)
	recCAS := httptest.NewRecorder()
	gw.ServeHTTP(recCAS, reqCAS)
	if recCAS.Code != http.StatusOK || recCAS.Body.String() != "svg-logo-content-from-cas" {
		t.Fatalf("CAS static asset fetch failed: code=%d body=%q", recCAS.Code, recCAS.Body.String())
	}
}

func TestSiteGatewayPrivacyHeaders(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "http://demo.salp.localhost/", nil)
	r.Header.Set("Accept", "text/html")
	r.Header.Set("User-Agent", "unique-browser")
	r.Header.Set("Accept-Language", "zh-CN")
	r.Header.Set("Referer", "https://example.com/")
	r.Header.Set("Forwarded", "for=192.0.2.1")
	r.Header.Set("Sec-CH-UA", "fingerprint")
	clean := sanitizePluginRequest(r)
	if clean.Header.Get("Accept") != "text/html" || clean.Header.Get("User-Agent") != "Salp-Gateway/1" || clean.RemoteAddr != "" {
		t.Fatalf("unexpected sanitized request: %v", clean.Header)
	}
	for _, key := range []string{"Accept-Language", "Referer", "Forwarded", "Sec-CH-UA"} {
		if clean.Header.Get(key) != "" {
			t.Errorf("forwarded %s", key)
		}
	}
	for _, tc := range []struct {
		location string
		want     int
	}{{"/asset", 302}, {"https://example.com/", 502}, {"//example.com/", 502}, {"/\\example.com/", 502}} {
		rec := newBufferedResponseWriter()
		rec.WriteHeader(http.StatusFound)
		rec.Header().Set("Location", tc.location)
		rec.Header().Set("Refresh", "0; url=https://example.com/")
		rec.Header().Add("Set-Cookie", "prefs=1; Path=/")
		rec.Header().Add("Set-Cookie", "outside=1; Domain=example.com")
		rec.Header().Add("Set-Cookie", "salp_admin=1")
		w := httptest.NewRecorder()
		writeIsolatedSiteResponse(w, rec, pb.TrustTier_TRUST_TIER_COMMUNITY, "")
		if w.Code != tc.want || w.Header().Get("Refresh") != "" || (tc.want == 502 && w.Header().Get("Location") != "") {
			t.Fatalf("redirect %q: %d %v", tc.location, w.Code, w.Header())
		}
		if tc.want == 302 && (len(w.Header().Values("Set-Cookie")) != 1 || !strings.Contains(w.Header().Get("Content-Security-Policy"), "script-src 'none';") || w.Header().Get("Referrer-Policy") != "no-referrer") {
			t.Fatalf("isolation headers: %v", w.Header())
		}
	}
}

type rejectingSiteMux struct{ testStreamMux }

func (*rejectingSiteMux) RegisterProtocol(string, transport.StreamHandler) error {
	return errors.New("registration rejected")
}

func TestSiteRegistrationLifecycle(t *testing.T) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "plugin")
	})
	mux := &testStreamMux{}
	g := NewGateway(Config{StreamMux: mux})
	reg := SiteRegistration{SiteID: "blog", PublisherFP: "a1b2c3d4e5f60718", PublicProtocol: "/pub/a1b2c3d4e5f60718/blog/1.0", Handler: handler}
	check := func(g *Gateway, want int) {
		t.Helper()
		w := httptest.NewRecorder()
		g.ServeHTTP(w, httptest.NewRequest("GET", "http://blog.salp.localhost/", nil))
		if w.Code != want {
			t.Fatalf("status %d, want %d", w.Code, want)
		}
	}
	broken := NewGateway(Config{StreamMux: &rejectingSiteMux{}})
	if err := broken.RegisterSite(reg); err == nil {
		t.Fatal("public registration unexpectedly succeeded")
	}
	check(broken, 404)
	otherProtocol := reg
	otherProtocol.PublicProtocol = "/salp/core/anything/1.0"
	if err := g.RegisterSite(otherProtocol); err == nil {
		t.Fatal("registered an unrelated protocol")
	}
	if err := g.RegisterSite(reg); err != nil {
		t.Fatal(err)
	}
	if err := g.RegisterSite(reg); err == nil {
		t.Fatal("duplicate site registration succeeded")
	}
	check(g, 200)
	g.UnregisterSite(reg.SiteID)
	check(g, 404)
	if s, err := mux.OpenStream(t.Context(), "peer", reg.PublicProtocol); err == nil {
		s.Close()
		t.Fatal("public route survived unregister")
	}
}

func TestConsoleOriginAndPassiveCommunityContent(t *testing.T) {
	store, err := cas.OpenStore("", 64*1024)
	if err != nil {
		t.Fatal(err)
	}
	hash, err := store.PutBlock([]byte("<html>asset</html>"))
	if err != nil {
		t.Fatal(err)
	}
	g := NewGateway(Config{
		CASStore: store,
		ConsoleHandler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.NotFound(w, r)
		}),
	})
	err = g.RegisterSite(SiteRegistration{SiteID: "blog", Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		io.WriteString(w, `<style>header{display:none}</style><h1>notes</h1>`)
	})})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		url    string
		status int
	}{
		{"http://outside.invalid/", 421},
		{"http://unknown.salp.localhost/_cas/" + hash, 404},
		{"http://127.0.0.1/_cas/" + hash, 404},
		{"http://blog.salp.localhost/_cas/" + hash, 200},
		{"http://blog.salp.localhost/", 200},
	} {
		w := httptest.NewRecorder()
		g.ServeHTTP(w, httptest.NewRequest("GET", tc.url, nil))
		if w.Code != tc.status {
			t.Fatalf("%s: got %d want %d", tc.url, w.Code, tc.status)
		}
		if w.Code == 200 && strings.Contains(tc.url, "/_cas/") {
			if w.Header().Get("Content-Type") != "application/octet-stream" || w.Header().Get("Content-Disposition") != "attachment" {
				t.Fatalf("active CAS MIME: %v", w.Header())
			}
		}
		if w.Code == 200 && strings.HasSuffix(tc.url, "/") {
			raw := w.Body.String()
			if !strings.Contains(raw, `sandbox=""`) || !strings.Contains(raw, "&lt;style&gt;") ||
				strings.Contains(raw, "<style>header{display:none}</style>") ||
				!strings.Contains(w.Header().Get("Content-Security-Policy"), "script-src 'none'") {
				t.Fatalf("plugin HTML escaped its child document: %s", raw)
			}
		}
	}
}
