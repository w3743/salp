package identity

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/w3743/salp/pkg/sealer"
	"github.com/w3743/salp/pkg/transport"
)

func newRoot(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

func makeCert(t *testing.T, rootPriv ed25519.PrivateKey, ident *NodeIdentity, issued, expires int64) []byte {
	t.Helper()
	raw, err := IssueAdmissionCert(AdmissionCert{
		NetworkID:     DefaultNetworkID,
		SubjectPubKey: ident.SignPublic,
		KEMPubKey:     ident.KEMPublic,
		IssuedAt:      issued,
		ExpiresAt:     expires,
	}, rootPriv)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestIdentityRoundTripSealed(t *testing.T) {
	dir := t.TempDir()
	s, err := sealer.NewPlatformSealer(sealer.SealerConfig{Dir: dir, Passphrase: []byte("pw")})
	if err != nil {
		t.Fatal(err)
	}
	id, err := LoadOrInitIdentity(s, dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := id.KEMEncapsulationKey(); err != nil {
		t.Fatalf("KEM public: %v", err)
	}
	if _, err := id.KEMDecapsulationKey(); err != nil {
		t.Fatalf("KEM private: %v", err)
	}
	again, err := LoadOrInitIdentity(s, dir)
	if err != nil {
		t.Fatal(err)
	}
	if again.PeerID != id.PeerID || again.SignPublic != id.SignPublic {
		t.Fatal("identity not persisted")
	}
}

func TestAdmissionCertVerifyAndReject(t *testing.T) {
	rootPub, rootPriv := newRoot(t)
	id, err := GenerateNodeIdentity()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	cert := makeCert(t, rootPriv, id, now.Add(-time.Minute).Unix(), now.Add(time.Hour).Unix())
	claims, err := VerifyAdmissionCert(cert, rootPub, now)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if claims.PeerID != id.PeerID {
		t.Fatalf("peer id = %q", claims.PeerID)
	}
	if _, err := VerifyAdmissionCert(cert, rootPub, now.Add(2*time.Hour)); !errors.Is(err, ExpiredError) {
		t.Fatalf("expected expiry, got %v", err)
	}
	otherPub, _, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := VerifyAdmissionCert(cert, otherPub, now); !errors.Is(err, SignatureError) {
		t.Fatalf("expected wrong-root signature error, got %v", err)
	}
	tampered := append([]byte(nil), cert...)
	tampered[len(tampered)-1] ^= 0x01
	if _, err := VerifyAdmissionCert(tampered, rootPub, now); err == nil {
		t.Fatal("expected tampered cert rejection")
	}
}

func TestTrustStoreRevocation(t *testing.T) {
	rootPub, _ := newRoot(t)
	ts := NewTrustStore(rootPub)
	if !ts.IsTrustedRoot(rootPub) {
		t.Fatal("root not trusted")
	}
	ts.RevokeHash("ABCDEF")
	ts.RevokePublisher(base64.RawURLEncoding.EncodeToString([]byte("publisher")))
	ts.RevokePeer("peer-1")
	if err := ts.CheckRevocation("abcdef", nil); !errors.Is(err, RevokedError) {
		t.Fatalf("hash revocation: %v", err)
	}
	if err := ts.CheckRevocation("other", []byte("publisher")); !errors.Is(err, RevokedError) {
		t.Fatalf("publisher revocation: %v", err)
	}
	if !ts.IsRevokedPeer("peer-1", nil) {
		t.Fatal("peer revocation")
	}
}

func TestInviteCodeRoundTrip(t *testing.T) {
	tok := InviteToken{
		NetworkID:      DefaultNetworkID,
		InviteID:       "inv-1",
		Token:          "secret-token",
		ServiceURL:     "https://join.example.invalid",
		BootstrapPeers: []string{"10.0.0.1:11010"},
		ExpiresAt:      time.Now().Add(time.Hour).Unix(),
	}
	full, err := EncodeInviteCode(tok)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(full, "INV3:") {
		t.Fatalf("full code prefix: %q", full)
	}
	parsed, err := ParseInviteCode(full)
	if err != nil {
		t.Fatalf("parse INV3: %v", err)
	}
	if parsed.InviteID != tok.InviteID || parsed.Token != tok.Token || parsed.Version != "INV3" {
		t.Fatalf("parsed = %+v", parsed)
	}
	short, err := EncodeInviteCodeShort(tok)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(short, "INV4:") {
		t.Fatalf("short code prefix: %q", short)
	}
	if parsed, err = ParseInviteCode(short); err != nil {
		t.Fatalf("parse INV4: %v", err)
	}
	if parsed.Version != "INV4" || parsed.ServiceURL != tok.ServiceURL {
		t.Fatalf("parsed short = %+v", parsed)
	}
	expired := tok
	expired.ExpiresAt = time.Now().Add(-time.Hour).Unix()
	expiredCode, err := EncodeInviteCode(expired)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseInviteCode(expiredCode); !errors.Is(err, ErrBadInvite) {
		t.Fatalf("expected expired invite rejection, got %v", err)
	}
	if _, err := ParseInviteCode("BAD:xxx"); err == nil {
		t.Fatal("expected bad prefix rejection")
	}
}

type testStream struct {
	net.Conn
}

func (s *testStream) ProtocolID() string { return JoinRelayProtocolID }
func (s *testStream) PeerID() string     { return "peer" }

type testMux struct {
	ctx context.Context
}

func (m *testMux) OpenStream(ctx context.Context, peerID, protocolID string) (transport.Stream, error) {
	server, client := net.Pipe()
	// Simulate the remote relay side on the server end of the pipe.
	go func() {
		_ = (&JoinRelay{Forward: func(ctx context.Context, req JoinRelayRequest) ([]byte, error) {
			return append([]byte("echo:"), req.Payload...), nil
		}}).HandleStream(ctx, &testStream{server})
		_ = server.Close()
	}()
	return &testStream{client}, nil
}
func (m *testMux) RegisterProtocol(string, transport.StreamHandler) error { return nil }
func (m *testMux) UnregisterProtocol(string)                              {}
func (m *testMux) Close() error                                           { return nil }

func TestJoinRelayViaPeer(t *testing.T) {
	invite := &InviteToken{InviteID: "inv-1", Token: "tok", ServiceURL: "http://join.invalid"}
	mux := &testMux{}
	// DialJoinViaPeer sets a 45s deadline on a net.Pipe; override clock by
	// using a pipe that supports deadlines (net.Pipe does).
	resp, err := DialJoinViaPeer(context.Background(), mux, "relay-peer", invite, []byte("encrypted-request"))
	if err != nil {
		t.Fatalf("DialJoinViaPeer: %v", err)
	}
	if string(resp) != "echo:encrypted-request" {
		t.Fatalf("resp = %q", resp)
	}
}

func TestJoinRelayHTTPBlocksLocalDestination(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("service-ok"))
	}))
	defer srv.Close()
	relay := &JoinRelay{}
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()
	go func() {
		_ = relay.HandleStream(context.Background(), &testStream{server})
	}()
	req := `{"invite_id":"i","service_url":"` + srv.URL + `","payload":"` + base64.StdEncoding.EncodeToString([]byte("opaque")) + `","hop_limit":2,"nonce":"n"}` + "\n"
	if _, err := client.Write([]byte(req)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4096)
	_ = client.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, err := client.Read(buf)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	var relayResp JoinRelayResponse
	if err := json.Unmarshal(bytes.TrimSpace(buf[:n]), &relayResp); err != nil {
		t.Fatalf("decode relay response: %v (%q)", err, buf[:n])
	}
	if len(relayResp.Payload) != 0 || !strings.Contains(relayResp.Error, "permitted public Internet") {
		t.Fatalf("unexpected relay result: %+v", relayResp)
	}
}
