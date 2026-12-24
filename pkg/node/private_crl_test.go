package node

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http/httptest"
	"net/netip"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/w3743/salp/pkg/identity"
	"github.com/w3743/salp/pkg/transport"
)

func TestPrivateCRLEnforcesMonotonicDurableRevocation(t *testing.T) {
	owner, victim, other := testDevice(t), testDevice(t), testDevice(t)
	d := &Node{ident: owner, fabricIPv4: "100.64.82.2", fabric: loopbackOverlayBackend{}, cfg: Config{DataDir: t.TempDir(), OverlayPort: 8800}}
	p, err := createPrivateNetwork(d, "CRL")
	if err != nil {
		t.Fatal(err)
	}
	root, err := decode32(p.Root)
	if err != nil {
		t.Fatal(err)
	}
	trust := identity.NewTrustStore(root[:])
	c, err := d.openPrivateCRL(p, root[:], trust)
	if err != nil {
		t.Fatal(err)
	}
	old := c.raw
	key, _ := decode32(victim.SignPublic)
	issuer := ed25519.NewKeyFromSeed(p.Issuer)
	raw, err := signedAdmission(p.ID, victim.SignPublic, issuer, time.Hour, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	nodePriv, _ := victim.PrivateKey()
	leaf, verify, err := identity.AdmissionTLS(nodePriv, raw, trust, p.ID)
	if err != nil || verify(leaf.Certificate) != nil {
		t.Fatalf("admission rejected before revoke: %v", err)
	}
	if seq, err := c.revoke(key, p.Issuer); err != nil || seq != 1 {
		t.Fatalf("first revocation %d %v", seq, err)
	}
	if seq, err := c.revoke(key, p.Issuer); err != nil || seq != 1 {
		t.Fatalf("replay should not increment %d %v", seq, err)
	}
	if !errors.Is(verify(leaf.Certificate), identity.RevokedError) {
		t.Fatal("running verifier accepted revoked unexpired admission")
	}
	for _, realm := range []string{p.ID, "salp-other"} {
		otherKey, _ := decode32(other.SignPublic)
		next, err := identity.SignPrivateCRL(realm, identity.PrivateCRL{Sequence: 2, Keys: [][32]byte{otherKey}}, issuer)
		if err != nil {
			t.Fatal(err)
		}
		if c.applyLocked(next) == nil {
			t.Fatal("accepted realm mismatch or dropped previous key")
		}
	}
	if c.applyLocked(old) == nil {
		t.Fatal("accepted signed rollback")
	}
	bad := bytes.Clone(c.raw)
	bad[len(bad)-1] ^= 1
	if c.applyLocked(bad) == nil {
		t.Fatal("accepted forged signature")
	}

	reloaded := identity.NewTrustStore(root[:])
	c2, err := d.openPrivateCRL(p, root[:], reloaded)
	if err != nil || c2.snapshot.Sequence != 1 {
		t.Fatalf("revocation did not restore: %v", err)
	}
	if _, _, err := identity.AdmissionTLS(nodePriv, raw, reloaded, p.ID); !errors.Is(err, identity.RevokedError) {
		t.Fatalf("restart accepted revoked admission: %v", err)
	}
	if err := os.WriteFile(c.path, bad, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := d.openPrivateCRL(p, root[:], identity.NewTrustStore(root[:])); err == nil {
		t.Fatal("damaged persisted state treated as empty")
	}
}

type crlTestFabric struct {
	mu        sync.Mutex
	listeners map[string]*crlTestListener
}

type crlTestBackend struct {
	f       *crlTestFabric
	address string
}

func (b *crlTestBackend) Start(_ context.Context, c transport.GlobalMeshConfig) error {
	p, err := netip.ParsePrefix(c.IPv4)
	if err != nil {
		return err
	}
	b.address = p.Addr().String()
	return nil
}
func (b *crlTestBackend) Listen(_ context.Context, p uint16) (net.Listener, error) {
	a := fmt.Sprintf("%s:%d", b.address, p)
	l := &crlTestListener{addr: a, ch: make(chan net.Conn), done: make(chan struct{})}
	b.f.mu.Lock()
	defer b.f.mu.Unlock()
	b.f.listeners[a] = l
	return l, nil
}
func (b *crlTestBackend) Dial(ctx context.Context, a string) (net.Conn, error) {
	b.f.mu.Lock()
	l := b.f.listeners[a]
	b.f.mu.Unlock()
	if l == nil {
		return nil, net.ErrClosed
	}
	x, y := net.Pipe()
	select {
	case l.ch <- y:
		return x, nil
	case <-ctx.Done():
	case <-l.done:
	}
	x.Close()
	y.Close()
	return nil, net.ErrClosed
}
func (b *crlTestBackend) AddPeers([]string) error { return nil }
func (b *crlTestBackend) Close() error            { return nil }

type crlTestAddr string

func (a crlTestAddr) Network() string { return "salp-test" }
func (a crlTestAddr) String() string  { return string(a) }

type crlTestListener struct {
	addr string
	ch   chan net.Conn
	done chan struct{}
	once sync.Once
}

func (l *crlTestListener) Addr() net.Addr { return crlTestAddr(l.addr) }
func (l *crlTestListener) Close() error   { l.once.Do(func() { close(l.done) }); return nil }
func (l *crlTestListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ch:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func TestPrivateCRLOwnerAPISyncAndEnforcement(t *testing.T) {
	fabric := &crlTestFabric{listeners: make(map[string]*crlTestListener)}
	old := sharedFabricBackend
	sharedFabricBackend = func() transport.OverlayBackend { return &crlTestBackend{f: fabric} }
	defer func() { sharedFabricBackend = old }()
	newNode := func(dir, addr string) *Node {
		t.Helper()
		n, err := New(Config{Mode: "desktop", DataDir: dir, Role: "leaf", OverlayPort: 8800, SharedFabricIPv4: addr, SharedFabricListen: true})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = n.Close(context.Background()) })
		return n
	}
	owner, healthy, victim := newNode(t.TempDir(), "100.64.83.2"), newNode(t.TempDir(), "100.64.83.3"), newNode(t.TempDir(), "100.64.83.4")
	request := func(n *Node, path string, data any, csrf bool, want int) map[string]any {
		t.Helper()
		raw, err := json.Marshal(data)
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest("POST", "http://127.0.0.1"+path, bytes.NewReader(raw))
		req.RemoteAddr = "127.0.0.1:10101"
		if csrf {
			req.Header.Set("X-Salp-CSRF", n.csrf)
		}
		w := httptest.NewRecorder()
		n.Handler().ServeHTTP(w, req)
		if w.Code != want {
			t.Fatalf("%s: got %d, want %d: %s", path, w.Code, want, w.Body.String())
		}
		var out map[string]any
		if w.Code == 200 && json.Unmarshal(w.Body.Bytes(), &out) != nil {
			t.Fatal("invalid response")
		}
		return out
	}
	request(owner, "/api/network/create", map[string]string{"network_name": "CRL test"}, true, 200)
	join := func(n *Node) string {
		code := request(n, "/api/network/device", nil, true, 200)["device_code"].(string)
		request(owner, "/api/invite/create", map[string]string{"device_code": code, "bootstrap_address": "192.0.2.5:11010"}, true, 400)
		invite := request(owner, "/api/invite/create", map[string]string{"device_code": code}, true, 200)["invite_code"].(string)
		request(n, "/api/join?dry_run=true", map[string]string{"invite": invite}, true, 200)
		if n.privateNet != nil {
			t.Fatal("dry run joined a private network")
		}
		request(n, "/api/join", map[string]string{"invite": invite}, true, 200)
		request(n, "/api/join", map[string]string{"invite": invite}, true, 409)
		return code
	}
	join(healthy)
	code := join(victim)
	request(owner, "/api/network/revoke", map[string]string{"device_code": code}, false, 401)
	request(healthy, "/api/network/revoke", map[string]string{"device_code": code}, true, 403)
	probe := func(client, target *Node) error {
		private, err := client.ident.PrivateKey()
		if err != nil {
			return err
		}
		defer clear(private)
		pub, err := target.ident.PublicKey()
		if err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		defer cancel()
		at := target.ident.PeerID + "@" + target.privateMux.ListenAddr()
		s, err := client.privateMux.OpenStream(ctx, at, transport.ProbeProtocolID)
		if err != nil {
			return err
		}
		defer s.Close()
		_, err = transport.PingDropPeer(ctx, s, private, pub, false)
		return err
	}
	if err := probe(victim, healthy); err != nil {
		t.Fatalf("healthy node rejected valid device: %v", err)
	}
	out := request(owner, "/api/network/revoke", map[string]string{"device_code": code}, true, 200)
	if out["sequence"] != float64(1) {
		t.Fatalf("bad revoke response: %v", out)
	}
	if err := probe(victim, owner); err == nil {
		t.Fatal("owner accepted revoked device")
	}
	if err := healthy.privateCRL.sync(t.Context(), healthy.privateMux); err != nil {
		t.Fatal(err)
	}
	if err := probe(victim, healthy); err == nil {
		t.Fatal("synced guest accepted revoked device")
	}
	healthyDir := healthy.cfg.DataDir
	if err := healthy.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	healthy = newNode(healthyDir, "100.64.83.3")
	if err := probe(victim, healthy); err == nil {
		t.Fatal("guest restart accepted revoked device")
	}
	if err := probe(healthy, owner); err != nil {
		t.Fatalf("revoking another peer broke healthy member: %v", err)
	}
}
