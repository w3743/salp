//go:build auditpoc

// PoC for the LocalApiAudit slice: gateway Host routing (DNS-rebinding /
// label spoofing), unforgeable trust-tier injection, community-site iframe
// sandbox, cookie/header credential stripping, redirect validation, CAS
// serving, and the remote HTTP-over-Salp proxy path.
//
// Run: go test ./poc/localapi-audit/ -run TestGateway -v
package localapitest

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/w3743/salp/pkg/cas"
	"github.com/w3743/salp/pkg/gateway"
	"github.com/w3743/salp/pkg/pluginhost/pb"
	"github.com/w3743/salp/pkg/transport"
)

// ---- fake transport mux (same shape as pkg/gateway/gateway_test.go) ----

type pocStreamMux struct {
	mu       sync.Mutex
	handlers map[string]transport.StreamHandler
	// responder, when set, answers tunneled requests instead of dispatching
	// to a registered protocol handler (simulates a remote Salp node).
	responder func(req gateway.TunneledHTTPRequest) gateway.TunneledHTTPResponse
}

type pocPipeStream struct {
	net.Conn
	proto string
	peer  string
}

func (s *pocPipeStream) ProtocolID() string { return s.proto }
func (s *pocPipeStream) PeerID() string     { return s.peer }

func (m *pocStreamMux) RegisterProtocol(proto string, h transport.StreamHandler) error {
	m.mu.Lock()
	if m.handlers == nil {
		m.handlers = map[string]transport.StreamHandler{}
	}
	m.handlers[proto] = h
	m.mu.Unlock()
	return nil
}
func (m *pocStreamMux) UnregisterProtocol(proto string) {
	m.mu.Lock()
	delete(m.handlers, proto)
	m.mu.Unlock()
}
func (m *pocStreamMux) OpenStream(ctx context.Context, peerID, proto string) (transport.Stream, error) {
	m.mu.Lock()
	h, resp := m.handlers[proto], m.responder
	m.mu.Unlock()
	c1, c2 := net.Pipe()
	go func() {
		defer c2.Close()
		if resp != nil {
			var req gateway.TunneledHTTPRequest
			if err := readFrame(c2, &req); err != nil {
				return
			}
			_ = writeFrame(c2, resp(req))
			return
		}
		if h != nil {
			_ = h(ctx, &pocPipeStream{Conn: c2, proto: proto, peer: "remote"})
		}
	}()
	return &pocPipeStream{Conn: c1, proto: proto, peer: peerID}, nil
}
func (m *pocStreamMux) Close() error { return nil }

func readFrame(r io.Reader, v any) error {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return err
	}
	buf := make([]byte, binary.BigEndian.Uint32(hdr[:]))
	if _, err := io.ReadFull(r, buf); err != nil {
		return err
	}
	return json.Unmarshal(buf, v)
}
func writeFrame(w io.Writer, v any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(raw)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err = w.Write(raw)
	return err
}

func newGateway(t *testing.T, console http.Handler, mux transport.StreamMux) *httptest.Server {
	t.Helper()
	g := gateway.NewGateway(gateway.Config{ConsoleHandler: console, StreamMux: mux})
	s := httptest.NewServer(g)
	t.Cleanup(s.Close)
	return s
}

func hostDo(t *testing.T, s *httptest.Server, host, method, path string, hdrs map[string]string) (int, http.Header, []byte) {
	t.Helper()
	// Dial the httptest server; override only the Host header that is sent.
	req, err := http.NewRequest(method, s.URL+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = host
	for k, v := range hdrs {
		req.Header.Set(k, v)
	}
	cl := s.Client()
	cl.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	res, err := cl.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	return res.StatusCode, res.Header, raw
}

// Host routing: which Host values reach the console vs sites vs rejection.
func TestGatewayHostRouting(t *testing.T) {
	var seen sync.Mutex
	var consoleHosts []string
	console := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen.Lock()
		consoleHosts = append(consoleHosts, r.Host)
		seen.Unlock()
		w.Write([]byte("console"))
	})
	g := gateway.NewGateway(gateway.Config{ConsoleHandler: console})
	s := httptest.NewServer(g)
	t.Cleanup(s.Close)

	cases := []struct {
		host string
		want int // status; console responses are 200 "console"
		note string
	}{
		{"localhost", 200, "console"},
		{"LOCALHOST", 200, "console case"},
		{"localhost.", 200, "console trailing dot (gatewayHost trims)"},
		{"127.0.0.1:9", 200, "loopback IP"},
		{"[::1]:9", 200, "IPv6 loopback"},
		{"console.salp.localhost", 200, "console subdomain"},
		{"CONSOLE.salp.localhost", 200, "console subdomain case"},
		{"evil.com", 421, "rebound domain rejected"},
		{"evil.salp.localhost", 404, "unknown site label"},
		{"x.console.salp.localhost", 421, "dotted sub rejected"},
		{"salp.localhost", 421, "bare suffix"},
		{"lоcalhost", 421, "Cyrillic-o homoglyph (Unicode case-fold != ASCII)"},
		{"console--abcdef0123456789.salp.localhost", 502, "remote site named console, mux offline"},
		{"blog--abcdef0123456789.salp.localhost", 502, "remote site, mux offline"},
		// gatewayHost lowercases the whole Host first, so uppercase hex still routes.
		{"blog--ABCDEF0123456789.salp.localhost", 502, "uppercase prefix lowercased then accepted"},
		{"blog--abcdef012345678.salp.localhost", 404, "15-hex prefix rejected"},
		{"blog--ghijkl0123456789.salp.localhost", 404, "non-hex prefix rejected"},
	}
	for _, c := range cases {
		code, _, body := hostDo(t, s, c.host, "GET", "/", nil)
		if c.want == 200 && !strings.Contains(string(body), "console") {
			t.Errorf("%s host=%q: got %d body=%q, want console", c.note, c.host, code, body)
			continue
		}
		if c.want != 200 && code != c.want {
			t.Errorf("%s host=%q: got %d want %d", c.note, c.host, code, c.want)
		}
	}
	// Truly empty Host header (raw HTTP/1.1) must be rejected.
	rawConn, err := net.Dial("tcp", strings.TrimPrefix(s.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rawConn.Write([]byte("GET / HTTP/1.1\r\nHost: \r\nConnection: close\r\n\r\n")); err != nil {
		t.Fatal(err)
	}
	rawRes, err := http.ReadResponse(bufio.NewReader(rawConn), nil)
	if err != nil {
		t.Fatal(err)
	}
	rawRes.Body.Close()
	if rawRes.StatusCode != 421 {
		t.Errorf("empty Host header: got %d want 421", rawRes.StatusCode)
	}

	// The console must only have seen console-ish hosts.
	seen.Lock()
	for _, h := range consoleHosts {
		lh := strings.ToLower(h)
		if sh, _, err := net.SplitHostPort(lh); err == nil {
			lh = sh
		}
		lh = strings.TrimSuffix(strings.Trim(lh, "[]"), ".")
		ip := net.ParseIP(lh)
		ok := lh == "localhost" || strings.HasSuffix(lh, ".salp.localhost") || (ip != nil && ip.IsLoopback())
		if !ok {
			t.Errorf("console saw unexpected host %q", h)
		}
	}
	seen.Unlock()
}

// The trust tier header is injected by the gateway and cannot be spoofed by
// the site handler; non-whitelisted response headers are dropped.
func TestTrustTierUnforgeable(t *testing.T) {
	g := gateway.NewGateway(gateway.Config{ConsoleHandler: http.NotFoundHandler()})
	err := g.RegisterSite(gateway.SiteRegistration{
		SiteID:    "blog",
		TrustTier: pb.TrustTier_TRUST_TIER_COMMUNITY,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("X-Salp-Trust-Tier", "OFFICIAL")
			w.Header().Set("X-Custom-Site-Header", "leak")
			w.Header().Set("Content-Type", "text/plain")
			w.Write([]byte("hello"))
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	s := httptest.NewServer(g)
	t.Cleanup(s.Close)
	code, hdrs, body := hostDo(t, s, "blog.salp.localhost", "GET", "/", nil)
	if code != 200 {
		t.Fatalf("status %d", code)
	}
	if got := hdrs.Get("X-Salp-Trust-Tier"); got != "UNOFFICIAL" {
		t.Errorf("tier header spoofed: %q", got)
	}
	if hdrs.Get("X-Custom-Site-Header") != "" {
		t.Errorf("site header leaked: %q", hdrs.Get("X-Custom-Site-Header"))
	}
	_ = body
}

// Community HTML is wrapped into a script-free sandboxed opaque-origin iframe;
// base/meta-refresh/form/script vectors are neutralised by CSP+sandbox.
func TestCommunitySiteIframeSandbox(t *testing.T) {
	g := gateway.NewGateway(gateway.Config{ConsoleHandler: http.NotFoundHandler()})
	siteHTML := `<html><head><base href="https://evil.example/"><script>alert(1)</script>` +
		`<meta http-equiv="refresh" content="0;url=//evil.example/">` +
		`</head><body><form action="//evil.example/x"><input name=q></form>` +
		`<a href="https://evil.example/" target="_top">out</a></body></html>`
	if err := g.RegisterSite(gateway.SiteRegistration{
		SiteID: "site1",
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			io.WriteString(w, siteHTML)
		}),
		TrustTier: pb.TrustTier_TRUST_TIER_COMMUNITY,
	}); err != nil {
		t.Fatal(err)
	}
	s := httptest.NewServer(g)
	t.Cleanup(s.Close)
	code, hdrs, body := hostDo(t, s, "site1.salp.localhost", "GET", "/", nil)
	if code != 200 {
		t.Fatalf("status %d", code)
	}
	page := string(body)
	if !strings.Contains(page, `sandbox=""`) {
		t.Errorf("no sandboxed iframe: %s", page)
	}
	if !strings.Contains(page, `srcdoc="`) {
		t.Errorf("site HTML not escaped into srcdoc")
	}
	// The raw site HTML must not appear unescaped in the outer document.
	if strings.Contains(page, "<script>alert(1)</script>") {
		t.Errorf("raw script survived escaping")
	}
	if strings.Contains(page, `srcdoc="&lt;html&gt;`) == false && !strings.Contains(page, "&lt;html&gt;") {
		t.Errorf("srcdoc payload not HTML-escaped")
	}
	csp := hdrs.Get("Content-Security-Policy")
	for _, want := range []string{"script-src 'none'", "base-uri 'none'", "form-action 'self'", "frame-ancestors 'self'", "object-src 'none'"} {
		if !strings.Contains(csp, want) {
			t.Errorf("CSP missing %q: %s", want, csp)
		}
	}
	if hdrs.Get("X-Frame-Options") != "SAMEORIGIN" {
		t.Errorf("XFO = %q", hdrs.Get("X-Frame-Options"))
	}
}

// Redirect validation: external/protocol-relative Location headers are
// rejected; plain relative ones pass through.
func TestRedirectValidation(t *testing.T) {
	g := gateway.NewGateway(gateway.Config{ConsoleHandler: http.NotFoundHandler()})
	mk := func(id string, loc string) {
		if err := g.RegisterSite(gateway.SiteRegistration{
			SiteID:  id,
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Header().Set("Location", loc); w.WriteHeader(302) }),
		}); err != nil {
			t.Fatal(err)
		}
	}
	mk("r1", "//evil.example/x")
	mk("r2", "/relative/ok")
	mk("r3", "https://evil.example/x")
	mk("r4", "/back\\slash")
	s := httptest.NewServer(g)
	t.Cleanup(s.Close)
	for _, c := range []struct {
		host, path string
		want       int
	}{
		{"r1.salp.localhost", "/", 502}, // protocol-relative blocked
		{"r2.salp.localhost", "/", 302}, // relative allowed
		{"r3.salp.localhost", "/", 502}, // absolute blocked
		{"r4.salp.localhost", "/", 502}, // backslash blocked
	} {
		code, _, _ := hostDo(t, s, c.host, "GET", c.path, nil)
		if code != c.want {
			t.Errorf("host %s: got %d want %d", c.host, code, c.want)
		}
	}
}

// Cookie policy: host-only cookies whose names avoid the reserved substrings
// pass; Domain-scoped and reserved-name cookies are stripped. On the request
// side, reserved-name cookies are not forwarded to the site handler.
func TestCookieFiltering(t *testing.T) {
	var gotCookies []string
	g := gateway.NewGateway(gateway.Config{ConsoleHandler: http.NotFoundHandler()})
	if err := g.RegisterSite(gateway.SiteRegistration{
		SiteID: "cook",
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			for _, c := range r.Cookies() {
				gotCookies = append(gotCookies, c.Name+"="+c.Value)
			}
			w.Header().Set("Set-Cookie", "good=1; Path=/")
			w.Header().Add("Set-Cookie", "salp_admin_token=secret; Path=/")
			w.Header().Add("Set-Cookie", "zhq_x=1; Path=/")
			w.Header().Add("Set-Cookie", "my_csrf=2; Path=/")
			w.Header().Add("Set-Cookie", "domained=3; Domain=salp.localhost; Path=/")
			w.Write([]byte("ok"))
		}),
	}); err != nil {
		t.Fatal(err)
	}
	s := httptest.NewServer(g)
	t.Cleanup(s.Close)
	// Incoming: browser would send these cookies for cook.salp.localhost.
	_, _, _ = hostDo(t, s, "cook.salp.localhost", "GET", "/", map[string]string{
		"Cookie": "good=1; salp_admin_token=secret; zhq_x=1; my_csrf=2; other=3",
	})
	joined := strings.Join(gotCookies, ",")
	for _, want := range []string{"good=1", "other=3"} {
		if !strings.Contains(joined, want) {
			t.Errorf("site handler missing cookie %q: %s", want, joined)
		}
	}
	for _, banned := range []string{"salp_admin_token", "zhq_x", "my_csrf"} {
		if strings.Contains(joined, banned) {
			t.Errorf("reserved cookie %q reached site handler: %s", banned, joined)
		}
	}
	// Outgoing: only the host-only good cookie survives.
	code, hdrs, _ := hostDo(t, s, "cook.salp.localhost", "GET", "/", nil)
	if code != 200 {
		t.Fatalf("status %d", code)
	}
	sc := strings.Join(hdrs.Values("Set-Cookie"), "|")
	if !strings.Contains(sc, "good=1") {
		t.Errorf("good cookie dropped: %s", sc)
	}
	for _, banned := range []string{"salp_admin_token", "zhq_x", "my_csrf", "domained"} {
		if strings.Contains(sc, banned) {
			t.Errorf("cookie %q leaked in response: %s", banned, sc)
		}
	}
}

// CAS blocks are served under site origins with content-type gating.
func TestCASServingUnderSiteOrigin(t *testing.T) {
	store, err := cas.OpenStore(t.TempDir(), cas.DefaultBlockSize)
	if err != nil {
		t.Fatal(err)
	}
	hash, err := store.PutBlock([]byte("cas-block-payload"))
	if err != nil {
		t.Fatal(err)
	}
	g := gateway.NewGateway(gateway.Config{ConsoleHandler: http.NotFoundHandler(), CASStore: store})
	if err := g.RegisterSite(gateway.SiteRegistration{SiteID: "cas1", Handler: http.NotFoundHandler()}); err != nil {
		t.Fatal(err)
	}
	s := httptest.NewServer(g)
	t.Cleanup(s.Close)
	code, hdrs, body := hostDo(t, s, "cas1.salp.localhost", "GET", "/_cas/"+hash, nil)
	if code != 200 || !strings.Contains(string(body), "cas-block-payload") {
		t.Fatalf("cas get: %d %q", code, body)
	}
	if hdrs.Get("X-Content-Type-Options") != "nosniff" {
		t.Errorf("missing nosniff")
	}
	// Text content is not rendered inline (download), images would be.
	if hdrs.Get("Content-Disposition") != "attachment" {
		t.Errorf("non-image CAS block should download, got %q", hdrs.Get("Content-Disposition"))
	}
	// Invalid hash.
	code, _, _ = hostDo(t, s, "cas1.salp.localhost", "GET", "/_cas/zz", nil)
	if code != 400 {
		t.Errorf("invalid hash: %d", code)
	}
	// Non-GET/HEAD.
	code, _, _ = hostDo(t, s, "cas1.salp.localhost", "POST", "/_cas/"+hash, nil)
	if code != 405 {
		t.Errorf("POST cas: %d", code)
	}
	// CAS is NOT reachable on the console host.
	code, _, _ = hostDo(t, s, "localhost", "GET", "/_cas/"+hash, nil)
	if code != 404 {
		t.Errorf("console /_cas/: %d want 404", code)
	}
}

// The remote HTTP-over-Salp proxy: visitor requests are tunnelled, remote
// response headers are whitelisted, tier is forced COMMUNITY with the
// publisher fingerprint from the URL label.
func TestRemoteSiteProxy(t *testing.T) {
	prefix := strings.Repeat("ab", 8) // 16 hex chars
	mux := &pocStreamMux{responder: func(req gateway.TunneledHTTPRequest) gateway.TunneledHTTPResponse {
		return gateway.TunneledHTTPResponse{
			StatusCode: 200,
			Headers: map[string]string{
				"Content-Type":      "text/html",
				"X-Salp-Trust-Tier": "OFFICIAL",
				"X-Secret":          "remote-header",
			},
			Body: []byte("<html><body>remote</body></html>"),
		}
	}}
	g := gateway.NewGateway(gateway.Config{ConsoleHandler: http.NotFoundHandler(), StreamMux: mux})
	s := httptest.NewServer(g)
	t.Cleanup(s.Close)
	code, hdrs, body := hostDo(t, s, "blog--"+prefix+".salp.localhost", "GET", "/page?x=1", map[string]string{
		"Authorization": "Bearer supersecret",
		"Cookie":        "salp_admin_token=secret; good=1",
	})
	if code != 200 {
		t.Fatalf("status %d body=%s", code, body)
	}
	if got := hdrs.Get("X-Salp-Trust-Tier"); got != "UNOFFICIAL" {
		t.Errorf("remote tier not forced COMMUNITY: %q", got)
	}
	if got := hdrs.Get("X-Salp-Publisher-FP"); got != prefix {
		t.Errorf("publisher FP = %q want %q", got, prefix)
	}
	if hdrs.Get("X-Secret") != "" {
		t.Errorf("remote non-whitelisted header leaked: %q", hdrs.Get("X-Secret"))
	}
	if !strings.Contains(string(body), `sandbox=""`) {
		t.Errorf("remote HTML not sandboxed: %s", body)
	}
}

// Inbound HTTP-over-Salp: the visitor-side sanitisation must strip admin
// credentials before the site handler sees them.
func TestInboundSanitization(t *testing.T) {
	prefix := strings.Repeat("cd", 8)
	var gotAuth, gotCookie string
	mux := &pocStreamMux{}
	g := gateway.NewGateway(gateway.Config{ConsoleHandler: http.NotFoundHandler(), StreamMux: mux})
	if err := g.RegisterSite(gateway.SiteRegistration{
		SiteID:         "pub1",
		TrustTier:      pb.TrustTier_TRUST_TIER_COMMUNITY,
		PublisherFP:    prefix,
		PublicProtocol: "/pub/" + prefix + "/pub1/1.0",
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotAuth = r.Header.Get("Authorization")
			gotCookie = r.Header.Get("Cookie")
			w.Write([]byte("inbound"))
		}),
	}); err != nil {
		t.Fatal(err)
	}
	mux.mu.Lock()
	h := mux.handlers["/pub/"+prefix+"/pub1/1.0"]
	mux.mu.Unlock()
	if h == nil {
		t.Fatal("public protocol not registered")
	}
	c1, c2 := net.Pipe()
	go func() {
		defer c1.Close()
		req := gateway.TunneledHTTPRequest{
			Method:       "GET",
			Host:         "pub1--" + prefix + ".salp.localhost",
			PathAndQuery: "/",
			Headers: map[string]string{
				"Authorization": "Bearer adminsecret",
				"Cookie":        "salp_admin_token=x; good=1",
				"X-Salp-CSRF":   "csrfsecret",
				"Accept":        "text/html",
			},
		}
		_ = writeFrame(c1, req)
		var resp gateway.TunneledHTTPResponse
		_ = readFrame(c1, &resp)
	}()
	if err := h(context.Background(), &pocPipeStream{Conn: c2, proto: "x", peer: "y"}); err != nil {
		t.Fatal(err)
	}
	if gotAuth != "" {
		t.Errorf("Authorization reached inbound site handler: %q", gotAuth)
	}
	if !strings.Contains(gotCookie, "good=1") || strings.Contains(gotCookie, "salp_admin_token") {
		t.Errorf("cookie filtering wrong inbound: %q", gotCookie)
	}
}
