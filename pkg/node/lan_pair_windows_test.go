package node

import (
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/w3743/salp/pkg/transport"
	"github.com/w3743/salp/pkg/transport/discovery"
	"github.com/w3743/salp/plugins/im"
)

// Opt-in two-host transport check, independent of persisted device identity.
// Start with SALP_LAN_PROBE=listen, then set it to the advertised IPv4:port
// on the peer. A successful exchange does not prove private membership.
func TestLANTransportPair(t *testing.T) {
	role := os.Getenv("SALP_LAN_PROBE")
	if role == "" {
		t.Skip("two Windows hosts required")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 35*time.Second)
	defer cancel()
	d := &Node{cfg: Config{Mode: "desktop"}}
	seed := role == "listen"
	cfg := Config{Mode: "desktop", SharedFabricIPv4: "100.64.71.1", desktopLAN: seed}
	if !seed {
		ep, err := netip.ParseAddrPort(role)
		if os.Getenv("SALP_TEST_DISCOVERY") == "1" && err == nil {
			links, e := desktopLANLinks(ctx)
			if e != nil {
				t.Fatal(e)
			}
			local, e := selectDesktopLAN(links)
			if e != nil {
				t.Fatal(e)
			}
			peers, e := discovery.ScanLAN(ctx, local)
			if e != nil {
				t.Fatal(e)
			}
			found := false
			for _, candidate := range peers {
				if candidate == ep {
					found = true
				}
			}
			if !found {
				t.Fatal("expected peer absent from discovery round")
			}
			t.Log("discovery matched expected peer")
		}
		if err != nil || !ep.Addr().Is4() || !ep.Addr().IsPrivate() || ep.Port() < 11010 || ep.Port() > 11012 {
			t.Fatal("invalid peer endpoint")
		}
		cfg.SharedFabricIPv4 = "100.64.71.2"
		cfg.Peers = []string{"tcp://" + role}
	}
	fabric, err := cfg.sharedFabricConfig()
	if err != nil {
		t.Fatal(err)
	}
	if err = d.startConfiguredFabric(ctx, fabric, seed); err != nil {
		t.Fatal(err)
	}
	defer d.stopFabric()
	var c net.Conn
	send, want := "ping", "pong"
	if seed {
		l, err := d.fabric.Listen(ctx, 17071)
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		stop := context.AfterFunc(ctx, func() { l.Close() })
		defer stop()
		if os.Getenv("SALP_TEST_DISCOVERY") == "1" {
			links, e := desktopLANLinks(ctx)
			if e != nil {
				t.Fatal(e)
			}
			local, e := selectDesktopLAN(links)
			if e != nil {
				t.Fatal(e)
			}
			announceCtx, stopDiscovery := context.WithCancel(ctx)
			finished := make(chan error, 1)
			go func() { finished <- discovery.ServeLAN(announceCtx, local, netip.MustParseAddrPort(d.lanEndpoint)) }()
			defer func() {
				stopDiscovery()
				if e := <-finished; e != nil && e != context.Canceled && e != context.DeadlineExceeded {
					t.Error(e)
				}
			}()
		}
		t.Logf("ready %s", d.lanEndpoint)
		c, err = l.Accept()
		if err != nil {
			t.Fatal(err)
		}
		send, want = want, send
	} else {
		for ctx.Err() == nil {
			attempt, done := context.WithTimeout(ctx, 3*time.Second)
			c, err = d.fabric.Dial(attempt, "100.64.71.1:17071")
			done()
			if err == nil {
				break
			}
			time.Sleep(300 * time.Millisecond)
		}
		if c == nil {
			t.Fatalf("overlay dial: %v", err)
		}
	}
	defer c.Close()
	if os.Getenv("SALP_TEST_PAIRING") == "1" {
		d.fabricIPv4 = cfg.SharedFabricIPv4
		testPrivatePair(t, ctx, d, seed, c)
		return
	}
	if err := c.SetDeadline(time.Now().Add(4 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if !seed {
		if _, err := io.WriteString(c, send); err != nil {
			t.Fatal(err)
		}
	}
	buf := make([]byte, len(want))
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != want {
		t.Fatalf("unexpected response: %v", err)
	}
	if seed {
		if _, err := io.WriteString(c, send); err != nil {
			t.Fatal(err)
		}
	}
}

// In this opt-in mode the harness must relay device and invitation lines over
// trusted stdio (e.g. pinned SSH). Never log the lines or store private keys.
// The test-only key setup travels inside authenticated mTLS; not production negotiation.
func testPrivatePair(t *testing.T, ctx context.Context, d *Node, owner bool, c net.Conn) {
	d.ident = testDevice(t)
	d.cfg.DataDir = t.TempDir()
	var profile privateNetwork
	var err error
	if owner {
		profile, err = createPrivateNetwork(d, "LAN test")
		if err != nil {
			t.Fatal(err)
		}
		defer clear(profile.Issuer)
	} else {
		device, e := pairingCode(d.ident)
		if e != nil {
			t.Fatal(e)
		}
		fmt.Println("DEVICE", device)
		var invite string
		if _, e = fmt.Fscanln(os.Stdin, &invite); e != nil {
			t.Fatal(e)
		}
		profile, err = readInvitation(d.ident, invite, time.Now())
		if err != nil {
			t.Fatal(err)
		}
	}
	mux, crl, err := d.startPrivateNetwork(profile)
	if err != nil {
		t.Fatal(err)
	}
	defer mux.Close()

	const testIMProtocol = "/salp/test/im/1"
	const testResumeProtocol = "/salp/test/im/resume/1"

	// Synchronize via a separate buffered channel receiving the first peerID before first svc.Serve (do not consume original sender channel)
	firstPeerIDCh := make(chan string, 1)

	if owner {
		svc := im.NewService(d.ident)
		sender := make(chan string, 1)
		if err := mux.RegisterProtocol(testIMProtocol, func(sCtx context.Context, s transport.Stream) error {
			if err := s.SetDeadline(time.Now().Add(15 * time.Second)); err != nil {
				return err
			}
			senderID := s.PeerID()
			ownerSecret := make([]byte, 32)
			if _, err := rand.Read(ownerSecret); err != nil {
				return err
			}
			ownerPriv, gErr := ecdh.X25519().GenerateKey(rand.Reader)
			if gErr != nil {
				return gErr
			}
			if rErr := svc.InitRatchetResponder(senderID, ownerSecret, ownerPriv); rErr != nil {
				return rErr
			}
			if _, wErr := s.Write(ownerSecret); wErr != nil {
				return wErr
			}
			if _, wErr := s.Write(ownerPriv.PublicKey().Bytes()); wErr != nil {
				return wErr
			}
			select {
			case sender <- senderID:
				firstPeerIDCh <- senderID
			default:
				firstPeerIDCh <- senderID
			}
			return svc.Serve(sCtx, s)
		}); err != nil {
			t.Fatal(err)
		}

		// Second protocol id with same owner svc.Serve(sCtx,s) without reinitializing any keys
		if err := mux.RegisterProtocol(testResumeProtocol, func(sCtx context.Context, s transport.Stream) error {
			if err := s.SetDeadline(time.Now().Add(15 * time.Second)); err != nil {
				return err
			}
			senderID := s.PeerID()

			// Require s.PeerID matches initial stream authenticated peer
			var initialPeerID string
			select {
			case initialPeerID = <-firstPeerIDCh:
			case <-ctx.Done():
				return fmt.Errorf("waiting for initial peerID: %v", ctx.Err())
			case <-time.After(5 * time.Second):
				return fmt.Errorf("waiting for initial peerID timed out")
			}

			if senderID != initialPeerID {
				return fmt.Errorf("resume peerID %s does not match initial peerID %s", senderID, initialPeerID)
			}

			// Use the SAME owner svc.Serve(sCtx,s) without reinitializing any keys
			return svc.Serve(sCtx, s)
		}); err != nil {
			t.Fatal(err)
		}

		var device string
		if _, err = fmt.Fscanln(os.Stdin, &device); err != nil {
			t.Fatal(err)
		}
		invite, e := inviteDevice(profile, device)
		if e != nil {
			t.Fatal(e)
		}
		fmt.Println("INVITE", invite)

		if err := c.SetReadDeadline(time.Now().Add(12 * time.Second)); err != nil {
			t.Fatal(err)
		}
		var ack [1]byte
		if _, err := io.ReadFull(c, ack[:]); err != nil {
			t.Fatalf("IM ack: %v", err)
		}
		if ack[0] != 1 {
			t.Fatalf("unexpected ack: %d", ack[0])
		}

		var receivedSender string
		select {
		case receivedSender = <-sender:
		case <-ctx.Done():
			t.Fatalf("waiting for IM handler: %v", ctx.Err())
		case <-time.After(5 * time.Second):
			t.Fatal("waiting for IM handler timed out")
		}

		c.SetDeadline(time.Time{})
		rec := httptest.NewRecorder()
		svc.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/state", nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("state status %d", rec.Code)
		}
		var state struct {
			Dms []im.DMRecord `json:"dms"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &state); err != nil {
			t.Fatal(err)
		}

		// Owner verify exactly two DM records in order, expected text and same authenticated sender
		if len(state.Dms) != 2 {
			t.Fatalf("expected exactly two DM records, got %d", len(state.Dms))
		}

		// First DM record: original message
		if state.Dms[0].From != receivedSender {
			t.Fatalf("DM[0] from %s, expected sender %s", state.Dms[0].From, receivedSender)
		}
		if state.Dms[0].Text != "你好 Salp" {
			t.Fatalf("DM[0] text %q, expected %q", state.Dms[0].Text, "你好 Salp")
		}

		// Second DM record: reconnected message
		if state.Dms[1].From != receivedSender {
			t.Fatalf("DM[1] from %s, expected sender %s", state.Dms[1].From, receivedSender)
		}
		if state.Dms[1].Text != "重新连接" {
			t.Fatalf("DM[1] text %q, expected %q", state.Dms[1].Text, "重新连接")
		}

		t.Log("IM exchange with resume verified")
		// Revoked certificate propagation test
		p, _, err := verifyDevice(device)
		if err != nil {
			t.Fatal(err)
		}
		key, err := decode32(p.Signing)
		if err != nil {
			t.Fatal(err)
		}
		seq, err := crl.revoke(key, profile.Issuer)
		if err != nil {
			t.Fatal(err)
		}
		if seq <= 0 {
			t.Fatalf("revoke seq %d, expected >0", seq)
		}
		if !crl.revokedDevice(device) {
			t.Fatal("crl.revokedDevice(device) returned false after revoke")
		}

		if err := c.SetDeadline(time.Now().Add(8 * time.Second)); err != nil {
			t.Fatal(err)
		}
		if _, err := c.Write([]byte{2}); err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadFull(c, ack[:]); err != nil {
			t.Fatalf("revoke ack: %v", err)
		}
		if ack[0] != 3 {
			t.Fatalf("revoke ack %d, expected 3", ack[0])
		}
		return
	}

	priv, err := d.ident.PrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(priv)

	stream, err := mux.OpenStream(ctx, crl.ownerAt, transport.ProbeProtocolID)
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()

	if _, err = transport.PingDropPeer(ctx, stream, priv, ed25519.PublicKey(crl.owner[:])); err != nil {
		t.Fatal(err)
	}
	t.Log("authenticated private probe succeeded")

	imStream, err := mux.OpenStream(ctx, crl.ownerAt, testIMProtocol)
	if err != nil {
		t.Fatal(err)
	}
	defer imStream.Close()

	if err = imStream.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}

	remoteSecret := make([]byte, 32)
	if _, err = io.ReadFull(imStream, remoteSecret); err != nil {
		t.Fatal(err)
	}
	remoteDHBytes := make([]byte, 32)
	if _, err = io.ReadFull(imStream, remoteDHBytes); err != nil {
		t.Fatal(err)
	}

	remoteDH, err := ecdh.X25519().NewPublicKey(remoteDHBytes)
	if err != nil {
		t.Fatal(err)
	}

	svc := im.NewService(d.ident)
	if _, err = svc.InitRatchetInitiator(imStream.PeerID(), remoteSecret, remoteDH); err != nil {
		t.Fatal(err)
	}

	env, err := svc.EncryptDM(imStream.PeerID(), []byte("你好 Salp"))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}

	frame := im.StreamFrame{
		Type:    "dm",
		From:    d.ident.PeerID,
		Payload: json.RawMessage(raw),
	}

	resp1, err := im.WriteStreamFrame(imStream, frame)
	if err != nil {
		t.Fatal(err)
	}
	if ok, _ := resp1["ok"].(bool); !ok {
		t.Fatalf("first frame rejected: %v", resp1)
	}
	if decrypted, _ := resp1["decrypted"].(bool); !decrypted {
		t.Fatalf("first frame not decrypted: %v", resp1)
	}

	resp2, err := im.WriteStreamFrame(imStream, frame)
	if err != nil {
		t.Fatal(err)
	}
	if resp2["ok"] != false {
		t.Fatalf("duplicate frame should have ok=false: %v", resp2)
	}

	// Guest after duplicate rejection MUST close first imStream
	imStream.Close()

	// Open a new private stream on resume protocol
	resumeStream, err := mux.OpenStream(ctx, crl.ownerAt, testResumeProtocol)
	if err != nil {
		t.Fatal(err)
	}
	defer resumeStream.Close()

	if err = resumeStream.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}

	// Send a SECOND distinct encrypted message "重新连接" using same ratchet session and new stream PeerID
	env2, err := svc.EncryptDM(resumeStream.PeerID(), []byte("重新连接"))
	if err != nil {
		t.Fatal(err)
	}
	raw2, err := json.Marshal(env2)
	if err != nil {
		t.Fatal(err)
	}

	frame2 := im.StreamFrame{
		Type:    "dm",
		From:    d.ident.PeerID,
		Payload: json.RawMessage(raw2),
	}

	resp3, err := im.WriteStreamFrame(resumeStream, frame2)
	if err != nil {
		t.Fatal(err)
	}

	// Require ok/decrypted true
	if ok, _ := resp3["ok"].(bool); !ok {
		t.Fatalf("resume frame rejected: %v", resp3)
	}
	if decrypted, _ := resp3["decrypted"].(bool); !decrypted {
		t.Fatalf("resume frame not decrypted: %v", resp3)
	}

	// Existing ack
	if _, err = c.Write([]byte{1}); err != nil {
		t.Fatal(err)
	}

	// Revoked certificate propagation test
	if err := c.SetDeadline(time.Now().Add(8 * time.Second)); err != nil {
		t.Fatal(err)
	}
	var msg [1]byte
	if _, err := io.ReadFull(c, msg[:]); err != nil {
		t.Fatalf("revoke msg: %v", err)
	}
	if msg[0] != 2 {
		t.Fatalf("revoke msg %d, expected 2", msg[0])
	}

	openCtx, openCancel := context.WithTimeout(ctx, 5*time.Second)
	defer openCancel()

	var probeErr error
	revokedStream, err := mux.OpenStream(openCtx, crl.ownerAt, transport.ProbeProtocolID)
	if err != nil {
		probeErr = err
	} else {
		defer revokedStream.Close()
		_, probeErr = transport.PingDropPeer(openCtx, revokedStream, priv, ed25519.PublicKey(crl.owner[:]))
	}
	if probeErr == nil {
		t.Fatal("revoked probe succeeded, expected TLS certificate error")
	}
	errText := probeErr.Error()
	t.Logf("revoked probe error: %v", probeErr)
	if !strings.Contains(errText, "bad certificate") &&
		!strings.Contains(errText, "unknown certificate") &&
		!strings.Contains(errText, "certificate revoked") {
		t.Fatalf("revoked probe: unexpected error %q", errText)
	}

	if _, err := c.Write([]byte{3}); err != nil {
		t.Fatal(err)
	}
}
