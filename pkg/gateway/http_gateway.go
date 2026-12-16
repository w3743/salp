// Package gateway implements Salp's local *.salp.localhost Origin-isolation
// HTTP gateway, HTTP-over-Salp decentralized remote website proxy, CAS static
// block offloading, and unforgeable Official vs Unofficial trust badge injection.
package gateway

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/w3743/salp/pkg/cas"
	"github.com/w3743/salp/pkg/pluginhost/pb"
	"github.com/w3743/salp/pkg/transport"
)

const (
	// SubdomainSuffix isolates every local plugin and remote Salp website in its
	// own browser Origin (Cookie, localStorage, IndexedDB, and ServiceWorker scope).
	SubdomainSuffix = ".salp.localhost"
	maxTunneledBody = 8 << 20 // 8 MiB per single HTTP-over-Salp request/response
)

// SiteRegistration describes a locally hosted plugin web app or public Salp site.
type SiteRegistration struct {
	SiteID         string
	TrustTier      pb.TrustTier
	PublisherFP    string
	PublicProtocol string // e.g. /pub/<pubkey_prefix>/<site>/1.0 when Mode == public
	Handler        http.Handler
}

// TunneledHTTPRequest is the wire representation carried over HTTP-over-Salp streams.
type TunneledHTTPRequest struct {
	Method       string            `json:"method"`
	Host         string            `json:"host"`
	PathAndQuery string            `json:"path_and_query"`
	Headers      map[string]string `json:"headers,omitempty"`
	Body         []byte            `json:"body,omitempty"`
}

// TunneledHTTPResponse is the wire response returned by a remote Salp website node.
type TunneledHTTPResponse struct {
	StatusCode int               `json:"status_code"`
	Headers    map[string]string `json:"headers,omitempty"`
	Body       []byte            `json:"body,omitempty"`
}

// Gateway multiplexes loopback requests across the host console, isolated local
// plugin sites (<plugin>.salp.localhost), CAS block acceleration (/_cas/<sha256>),
// and remote HTTP-over-Salp websites (<site>--<pubkey_prefix>.salp.localhost).
type Gateway struct {
	console http.Handler
	mux     transport.StreamMux
	casSwrm *cas.SwarmFetcher
	casStor *cas.Store

	mu          sync.RWMutex
	sites       map[string]SiteRegistration
	peerLookup  func(pubKeyPrefix string) (peerID string, ok bool)
	webSeedURLs []string
}

// Config configures the local Origin-isolation and HTTP-over-Salp gateway.
type Config struct {
	ConsoleHandler http.Handler
	StreamMux      transport.StreamMux
	CASStore       *cas.Store
	CASSwarm       *cas.SwarmFetcher
	PeerLookup     func(pubKeyPrefix string) (peerID string, ok bool)
	WebSeedURLs    []string
}

// NewGateway creates a new Origin-isolating HTTP gateway.
func NewGateway(cfg Config) *Gateway {
	console := cfg.ConsoleHandler
	if console == nil {
		console = http.NotFoundHandler()
	}
	return &Gateway{
		console:     console,
		mux:         cfg.StreamMux,
		casStor:     cfg.CASStore,
		casSwrm:     cfg.CASSwarm,
		sites:       make(map[string]SiteRegistration),
		peerLookup:  cfg.PeerLookup,
		webSeedURLs: append([]string(nil), cfg.WebSeedURLs...),
	}
}

// StartLoopbackGateway starts serving the Origin-isolating gateway strictly on a loopback address.
func (g *Gateway) StartLoopbackGateway(ctx context.Context, listenAddr string) (string, error) {
	if listenAddr == "" {
		listenAddr = "127.0.0.1:0"
	}
	host, _, err := net.SplitHostPort(listenAddr)
	if err != nil {
		return "", err
	}
	ip := net.ParseIP(host)
	if host != "localhost" && (ip == nil || !ip.IsLoopback()) {
		return "", fmt.Errorf("gateway: refusing non-loopback bind address %q", listenAddr)
	}
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return "", err
	}
	srv := &http.Server{
		Handler:           g,
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		<-ctx.Done()
		sCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(sCtx)
	}()
	go func() {
		_ = srv.Serve(ln)
	}()
	return ln.Addr().String(), nil
}

// RegisterSite mounts a local plugin web app under <siteID>.salp.localhost and,
// if PublicProtocol is set on g.mux, exposes it to remote Salp peers over mTLS.
func (g *Gateway) RegisterSite(reg SiteRegistration) error {
	id := strings.ToLower(strings.TrimSpace(reg.SiteID))
	if id == "" || id == "console" || strings.ContainsAny(id, "./:\\ ") {
		return fmt.Errorf("gateway: invalid site id %q", reg.SiteID)
	}
	if reg.Handler == nil {
		return errors.New("gateway: nil site handler")
	}
	reg.SiteID = id
	g.mu.Lock()
	g.sites[id] = reg
	g.mu.Unlock()

	if reg.PublicProtocol != "" && g.mux != nil {
		if err := g.mux.RegisterProtocol(reg.PublicProtocol, func(ctx context.Context, stream transport.Stream) error {
			return serveInboundSalpHTTP(ctx, stream, reg.Handler)
		}); err != nil {
			return err
		}
	}
	return nil
}

// UnregisterSite unmounts a site and unregisters any public HTTP-over-Salp protocol.
func (g *Gateway) UnregisterSite(siteID string) {
	id := strings.ToLower(strings.TrimSpace(siteID))
	g.mu.Lock()
	reg, ok := g.sites[id]
	delete(g.sites, id)
	g.mu.Unlock()
	if ok && reg.PublicProtocol != "" && g.mux != nil {
		g.mux.UnregisterProtocol(reg.PublicProtocol)
	}
}

// ServeHTTP enforces per-subdomain Origin isolation, strips host credentials,
// serves CAS static chunks, and injects unforgeable Official/Unofficial badges.
func (g *Gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// Universal content-addressed static asset offloading path (/_cas/<sha256>)
	if strings.HasPrefix(r.URL.Path, "/_cas/") {
		g.serveCASAsset(w, r)
		return
	}

	sub, isSub := parseSalpSubdomain(r.Host)
	if !isSub || sub == "console" {
		g.console.ServeHTTP(w, r)
		return
	}

	// Remote HTTP-over-Salp decentralized site address convention: <site>--<16hex_pubkey_prefix>.salp.localhost
	if siteName, pubPrefix, ok := strings.Cut(sub, "--"); ok && siteName != "" && len(pubPrefix) >= 8 {
		g.ProxyRemoteSalpSite(w, r, pubPrefix, siteName)
		return
	}

	g.mu.RLock()
	reg, exists := g.sites[sub]
	g.mu.RUnlock()
	if !exists {
		http.Error(w, "salp site not found", http.StatusNotFound)
		return
	}

	cleanReq := sanitizePluginRequest(r)
	rec := newBufferedResponseWriter()
	reg.Handler.ServeHTTP(rec, cleanReq)
	writeIsolatedSiteResponse(w, rec, reg.TrustTier, reg.PublisherFP)
}

func (g *Gateway) serveCASAsset(w http.ResponseWriter, r *http.Request) {
	hash := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(r.URL.Path, "/_cas/")))
	if !cas.ValidHash(hash) {
		http.Error(w, "invalid CAS block hash", http.StatusBadRequest)
		return
	}
	if g.casStor != nil {
		if blk, err := g.casStor.GetBlock(hash); err == nil {
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
			w.Header().Set("X-Content-Type-Options", "nosniff")
			_, _ = w.Write(blk)
			return
		}
	}
	if g.casSwrm != nil {
		var buf bytes.Buffer
		if err := g.casSwrm.FetchSwarm(r.Context(), hash, []string{hash}, g.webSeedURLs, &buf); err == nil {
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
			w.Header().Set("X-Content-Type-Options", "nosniff")
			_, _ = w.Write(buf.Bytes())
			return
		}
	}
	http.NotFound(w, r)
}

// ProxyRemoteSalpSite encapsulates an incoming browser request into a Salp mTLS
// stream (/pub/<targetPubKeyPrefix>/<siteName>/1.0) to the remote site owner's
// IPv6 terminal without requiring the visitor to install the plugin locally.
func (g *Gateway) ProxyRemoteSalpSite(w http.ResponseWriter, r *http.Request, targetPubKeyPrefix string, siteName string) {
	if g.mux == nil {
		http.Error(w, "salp overlay mux offline", http.StatusBadGateway)
		return
	}
	targetPeer := targetPubKeyPrefix
	if g.peerLookup != nil {
		if resolved, ok := g.peerLookup(targetPubKeyPrefix); ok && resolved != "" {
			targetPeer = resolved
		}
	}
	protocolID := fmt.Sprintf("/pub/%s/%s/1.0", strings.ToLower(targetPubKeyPrefix), siteName)

	cleanReq := sanitizePluginRequest(r)
	body, err := io.ReadAll(io.LimitReader(cleanReq.Body, maxTunneledBody))
	if err != nil {
		http.Error(w, "failed reading request body", http.StatusBadRequest)
		return
	}
	hdrs := make(map[string]string, len(cleanReq.Header))
	for k, vals := range cleanReq.Header {
		if len(vals) > 0 {
			hdrs[k] = vals[0]
		}
	}

	ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
	defer cancel()
	stream, err := g.mux.OpenStream(ctx, targetPeer, protocolID)
	if err != nil {
		http.Error(w, "remote salp site unreachable: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer stream.Close()

	wireReq := TunneledHTTPRequest{
		Method:       cleanReq.Method,
		Host:         cleanReq.Host,
		PathAndQuery: cleanReq.URL.RequestURI(),
		Headers:      hdrs,
		Body:         body,
	}
	if err := writeFramedJSON(stream, wireReq); err != nil {
		http.Error(w, "failed sending HTTP-over-Salp request", http.StatusBadGateway)
		return
	}
	var wireResp TunneledHTTPResponse
	if err := readFramedJSON(stream, &wireResp); err != nil {
		http.Error(w, "failed reading HTTP-over-Salp response", http.StatusBadGateway)
		return
	}

	rec := newBufferedResponseWriter()
	for k, v := range wireResp.Headers {
		rec.Header().Set(k, v)
	}
	status := wireResp.StatusCode
	if status < 100 || status > 599 {
		status = http.StatusOK
	}
	rec.WriteHeader(status)
	_, _ = rec.Write(wireResp.Body)
	// Remote /pub/<pubkey>/* websites are strictly marked COMMUNITY (Unofficial) with publisher fingerprint!
	writeIsolatedSiteResponse(w, rec, pb.TrustTier_TRUST_TIER_COMMUNITY, strings.ToLower(targetPubKeyPrefix))
}

func serveInboundSalpHTTP(_ context.Context, stream transport.Stream, h http.Handler) error {
	defer stream.Close()
	_ = stream.SetDeadline(time.Now().Add(15 * time.Second))
	var wireReq TunneledHTTPRequest
	if err := readFramedJSON(stream, &wireReq); err != nil {
		return err
	}
	path := wireReq.PathAndQuery
	if path == "" || !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	httpReq, err := http.NewRequest(wireReq.Method, "http://salp.local"+path, bytes.NewReader(wireReq.Body))
	if err != nil {
		return err
	}
	for k, v := range wireReq.Headers {
		httpReq.Header.Set(k, v)
	}
	cleanReq := sanitizePluginRequest(httpReq)
	rec := newBufferedResponseWriter()
	h.ServeHTTP(rec, cleanReq)

	hdrs := make(map[string]string, len(rec.header))
	for k, vals := range rec.header {
		if len(vals) > 0 {
			hdrs[k] = vals[0]
		}
	}
	return writeFramedJSON(stream, TunneledHTTPResponse{
		StatusCode: rec.statusCode(),
		Headers:    hdrs,
		Body:       rec.body.Bytes(),
	})
}

func sanitizePluginRequest(r *http.Request) *http.Request {
	clone := r.Clone(r.Context())
	clone.Header = make(http.Header)
	for _, key := range []string{"Accept", "Content-Type", "Range", "If-None-Match", "If-Modified-Since"} {
		for _, value := range r.Header.Values(key) {
			clone.Header.Add(key, value)
		}
	}
	clone.Header.Set("User-Agent", "Salp-Gateway/1")
	clone.RemoteAddr = ""
	for _, c := range r.Cookies() {
		if siteCookie(c.Name) {
			clone.AddCookie(c)
		}
	}
	return clone
}

func siteCookie(name string) bool {
	name = strings.ToLower(name)
	return !strings.Contains(name, "salp_admin") && !strings.Contains(name, "zhq_") && !strings.Contains(name, "csrf")
}

func isRelativeRedirect(raw string) bool {
	if raw == "" || raw != strings.TrimSpace(raw) || strings.ContainsRune(raw, '\\') || strings.ContainsAny(raw, "\r\n\t") || strings.HasPrefix(raw, "//") {
		return false
	}
	u, err := url.Parse(raw)
	return err == nil && !u.IsAbs() && u.Host == "" && u.User == nil && u.Opaque == ""
}

func parseSalpSubdomain(hostPort string) (string, bool) {
	h := strings.TrimSpace(hostPort)
	if sh, _, err := net.SplitHostPort(h); err == nil {
		h = sh
	}
	h = strings.ToLower(strings.TrimSuffix(h, "."))
	if !strings.HasSuffix(h, SubdomainSuffix) {
		return "", false
	}
	sub := strings.TrimSuffix(h, SubdomainSuffix)
	if sub == "" || strings.Contains(sub, ".") {
		return "", false
	}
	return sub, true
}

type bufferedResponseWriter struct {
	header http.Header
	code   int
	body   bytes.Buffer
}

func newBufferedResponseWriter() *bufferedResponseWriter {
	return &bufferedResponseWriter{header: make(http.Header)}
}

func (b *bufferedResponseWriter) Header() http.Header         { return b.header }
func (b *bufferedResponseWriter) Write(p []byte) (int, error) { return b.body.Write(p) }
func (b *bufferedResponseWriter) WriteHeader(statusCode int) {
	if b.code == 0 {
		b.code = statusCode
	}
}
func (b *bufferedResponseWriter) statusCode() int {
	if b.code == 0 {
		return http.StatusOK
	}
	return b.code
}

func writeIsolatedSiteResponse(w http.ResponseWriter, rec *bufferedResponseWriter, tier pb.TrustTier, publisherFP string) {
	locations := rec.header.Values("Location")
	if len(locations) > 1 || (len(locations) == 1 && !isRelativeRedirect(locations[0])) {
		http.Error(w, "external redirects are not allowed", http.StatusBadGateway)
		return
	}
	for _, key := range []string{"Content-Type", "Content-Language", "Cache-Control", "ETag", "Last-Modified", "Content-Range", "Accept-Ranges", "Location"} {
		for _, value := range rec.header.Values(key) {
			w.Header().Add(key, value)
		}
	}
	for _, value := range rec.header.Values("Set-Cookie") {
		cookie, err := http.ParseSetCookie(value)
		if err == nil && cookie.Domain == "" && siteCookie(cookie.Name) {
			w.Header().Add("Set-Cookie", cookie.String())
		}
	}
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "SAMEORIGIN")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), display-capture=(), payment=(), usb=()")
	policy := "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-src 'none'; object-src 'none'; frame-ancestors 'self'; form-action 'self'; base-uri 'none'"
	if tier == pb.TrustTier_TRUST_TIER_OFFICIAL {
		policy = "default-src 'self' 'unsafe-inline' data: blob:; connect-src 'self'; frame-ancestors 'self'; object-src 'none'; form-action 'self'; base-uri 'none'"
	}
	w.Header().Set("Content-Security-Policy", policy)

	tierLabel := "UNOFFICIAL"
	bannerText := "非官方社区站点（WASM 沙箱隔离）"
	bannerBg := "#7c2d12"
	if publisherFP != "" {
		w.Header().Set("X-Salp-Publisher-FP", publisherFP)
		bannerText = fmt.Sprintf("非官方社区站点（WASM 沙箱隔离）· 发布者公钥指纹: %s", html.EscapeString(publisherFP))
	}
	if tier == pb.TrustTier_TRUST_TIER_OFFICIAL {
		tierLabel = "OFFICIAL"
		bannerText = "樽海鞘官方签名插件"
		bannerBg = "#065f46"
	}
	w.Header().Set("X-Salp-Trust-Tier", tierLabel)

	payload := rec.body.Bytes()
	ct := strings.ToLower(w.Header().Get("Content-Type"))
	if ct == "" {
		ct = strings.ToLower(http.DetectContentType(payload))
	}
	if strings.Contains(ct, "text/html") {
		badgeHTML := fmt.Sprintf(
			`<div id="salp-host-trust-bar" data-salp-trust="%s" style="position:sticky;top:0;z-index:2147483647;background:%s;color:#fff;font:600 12px/28px system-ui,sans-serif;padding:0 12px;text-align:left;box-shadow:0 1px 3px rgba(0,0,0,.3)">%s</div>`,
			tierLabel, bannerBg, bannerText,
		)
		payload = injectTopTrustBanner(payload, []byte(badgeHTML))
		if w.Header().Get("Content-Type") == "" {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
		}
	}

	w.WriteHeader(rec.statusCode())
	_, _ = w.Write(payload)
}

func injectTopTrustBanner(htmlBytes, banner []byte) []byte {
	lower := bytes.ToLower(htmlBytes)
	if idx := bytes.Index(lower, []byte("<body")); idx >= 0 {
		if closeIdx := bytes.IndexByte(htmlBytes[idx:], '>'); closeIdx >= 0 {
			insertPos := idx + closeIdx + 1
			out := make([]byte, 0, len(htmlBytes)+len(banner))
			out = append(out, htmlBytes[:insertPos]...)
			out = append(out, banner...)
			out = append(out, htmlBytes[insertPos:]...)
			return out
		}
	}
	return append(append([]byte(nil), banner...), htmlBytes...)
}

func writeFramedJSON(w io.Writer, v any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if len(raw) > maxTunneledBody+65536 {
		return errors.New("gateway: HTTP-over-Salp frame exceeds limit")
	}
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(raw)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err = w.Write(raw)
	return err
}

func readFramedJSON(r io.Reader, out any) error {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return err
	}
	size := binary.BigEndian.Uint32(hdr[:])
	if size == 0 || size > maxTunneledBody+65536 {
		return fmt.Errorf("gateway: invalid HTTP-over-Salp frame size %d", size)
	}
	raw := make([]byte, size)
	if _, err := io.ReadFull(r, raw); err != nil {
		return err
	}
	return json.Unmarshal(raw, out)
}
